package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"html"
	"log"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"picoman/internal/agent"
	"picoman/internal/config"
	maxclient "picoman/internal/max"
	"picoman/internal/outbox"
	"picoman/internal/tg"
	"picoman/internal/transport"
)

type transportHub struct {
	cfg       *config.Config
	clients   map[string]transport.Client
	out       *outbox.Store
	available func(string) bool
}

var criticalRetryDelay = 5 * time.Second

func (h *transportHub) destinations() []transport.Address {
	var result []transport.Address
	if h.clients["tg"] != nil && !h.cfg.TransportDisabled("tg") && (h.available == nil || h.available("tg")) {
		for _, id := range h.cfg.AllowedUsers {
			result = append(result, transport.Address{Transport: "tg", ChatID: strconv.FormatInt(id, 10)})
		}
	}
	if h.clients["mx"] != nil && !h.cfg.TransportDisabled("mx") && (h.available == nil || h.available("mx")) {
		for _, id := range h.cfg.MaxAllowedUsers {
			result = append(result, transport.Address{Transport: "mx", ChatID: strconv.FormatInt(id, 10)})
		}
	}
	return result
}

func runDaemon() {
	cfg, err := config.Load()
	if err != nil {
		log.Fatalf("load config: %v", err)
	}
	clients := make(map[string]transport.Client)
	var bot *tg.Client
	if cfg.TelegramToken != "" && len(cfg.AllowedUsers) > 0 {
		bot = tg.New(cfg.TelegramToken)
		clients["tg"] = bot
	}
	var maxBot *maxclient.Client
	if cfg.MaxToken != "" && len(cfg.MaxAllowedUsers) > 0 {
		maxBot = maxclient.New(cfg.MaxToken)
		clients["mx"] = maxBot
	}
	if len(clients) == 0 {
		log.Fatal("at least one configured transport is required; run picoman setup")
	}
	if enabledTransportCount(cfg, clients) == 0 {
		log.Fatal("at least one configured transport must be enabled")
	}
	if err := config.LoadHostDB(cfg); err != nil {
		criticalNotifyConfigured(cfg, clients, "hostdb", err)
		log.Fatalf("load host db: %v", err)
	}
	if err := os.MkdirAll(cfg.WorkDir, 0o700); err != nil {
		criticalNotifyConfigured(cfg, clients, "workdir", err)
		log.Fatalf("create work dir: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	st := agent.New(cfg.KeyPath, config.MaxTTL(cfg), config.MaxHostTTL(cfg))
	out, err := outbox.Open(config.DBPath(), clients)
	if err != nil {
		criticalNotifyConfigured(cfg, clients, "outbox", err)
		log.Fatalf("open outbox: %v", err)
	}
	defer out.Close()
	hub := &transportHub{cfg: cfg, clients: clients, out: out}
	out.SetAlertSink(func(text string) { go hub.criticalNotify("outbox", errors.New(text)) })
	audit := newAuditState(cfg.LogLevel)
	audit.attachStore(out.Digest(), out.SetDigest)
	manager := newTransportManager(ctx, hub, st, audit)
	hub.available = manager.isRoutable
	out.SetTransportEnabled(func(name string) bool { return !cfg.TransportDisabled(name) && manager.isReady(name) })

	outboxCtx, stopOutbox := context.WithCancel(context.Background())
	defer stopOutbox()
	go out.Run(outboxCtx)
	go runControl(ctx, cfg, st, hub, audit)
	audit.sendDigest(hub, nil, time.Now(), false)
	go runDigest(ctx, hub, audit)
	go watchUnlockExpiry(ctx, st, hub, audit)

	marker := readRestartMarker()
	if marker.Reason == "update" {
		hub.notify(false, infoText(updateLifecycleText(marker)), nil)
	} else {
		hub.notify(false, infoText(lifecycleText("started")), nil)
	}

	// Auto-unseal in a goroutine so startup is not blocked on a potentially
	// slow or interactive unseal command. Notifies separately when done.
	go startupAutoUnseal(ctx, cfg, st, hub)

	// Menu is decorative; publish it in the background so a slow setMyCommands
	// never delays the Telegram control loop.
	if bot != nil {
		go func() {
			if err := bot.SetMyCommands(ctx, menuCommands); err != nil {
				log.Printf("set commands: %v", err)
			}
		}()
	}
	manager.startConfigured()
	<-ctx.Done()

	st.Seal()
	audit.sendDigest(hub, nil, time.Now(), false)
	hub.notify(false, infoText(lifecycleText("stopped")), nil)
	// Stop the Run goroutine first so it doesn't race Flush on next().
	stopOutbox()
	<-out.Done()
	flushOutbox(out)
}

func lifecycleText(event string) string {
	return "picoman " + version + " " + event
}

type transportManager struct {
	ctx           context.Context
	hub           *transportHub
	st            *agent.State
	audit         *auditState
	mu            sync.Mutex
	toggleMu      sync.Mutex
	cancel        map[string]context.CancelFunc
	connectCancel map[string]context.CancelFunc
	connectGen    map[string]uint64
	pollGen       map[string]uint64
	nextGen       uint64
	ready         map[string]bool
	failed        map[string]string
	handshakes    map[string]func(context.Context) error
}

func newTransportManager(ctx context.Context, hub *transportHub, st *agent.State, audit *auditState) *transportManager {
	m := &transportManager{ctx: ctx, hub: hub, st: st, audit: audit, cancel: map[string]context.CancelFunc{}, connectCancel: map[string]context.CancelFunc{}, connectGen: map[string]uint64{}, pollGen: map[string]uint64{}, ready: map[string]bool{}, failed: map[string]string{}, handshakes: map[string]func(context.Context) error{}}
	if bot, ok := hub.clients["tg"].(*tg.Client); ok {
		m.handshakes["tg"] = func(ctx context.Context) error { _, err := bot.GetMe(ctx); return err }
	}
	if bot, ok := hub.clients["mx"].(*maxclient.Client); ok {
		m.handshakes["mx"] = func(ctx context.Context) error {
			if _, err := bot.GetMe(ctx); err != nil {
				return err
			}
			return bot.Drain(ctx)
		}
	}
	return m
}

func (m *transportManager) isRoutable(name string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.failed[name] == ""
}

func (m *transportManager) isReady(name string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.ready[name] && m.failed[name] == ""
}

func (m *transportManager) failure(name string) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.failed[name]
}

func (m *transportManager) startConfigured() {
	for _, name := range []string{"tg", "mx"} {
		if m.hub.clients[name] != nil && !m.hub.cfg.TransportDisabled(name) {
			m.start(name)
		}
	}
}

func (m *transportManager) start(name string) {
	m.mu.Lock()
	if m.cancel[name] != nil || m.connectCancel[name] != nil || m.hub.clients[name] == nil || m.hub.cfg.TransportDisabled(name) {
		m.mu.Unlock()
		return
	}
	m.nextGen++
	gen := m.nextGen
	connectCtx, connectCancel := context.WithCancel(m.ctx)
	m.connectCancel[name] = connectCancel
	m.connectGen[name] = gen
	m.ready[name] = false
	delete(m.failed, name)
	m.mu.Unlock()
	go func() {
		defer func() {
			m.mu.Lock()
			if m.connectGen[name] == gen {
				delete(m.connectCancel, name)
				delete(m.connectGen, name)
			}
			m.mu.Unlock()
		}()
		backoff := time.Second
		for connectCtx.Err() == nil && !m.hub.cfg.TransportDisabled(name) {
			ctx, cancel := context.WithTimeout(connectCtx, 45*time.Second)
			err := m.handshake(ctx, name)
			cancel()
			if err == nil {
				m.mu.Lock()
				delete(m.failed, name)
				m.mu.Unlock()
				m.startPoll(name, gen)
				return
			}
			if m.markUnavailable(name, "handshake", err) {
				return
			}
			log.Printf("transport %s handshake failed: %v (retry in %s)", name, err, backoff)
			if !sleepWithCtx(connectCtx, backoff) {
				return
			}
			if backoff < time.Minute {
				backoff *= 2
			}
		}
	}()
}

func (m *transportManager) markUnavailable(name, phase string, err error) bool {
	var apiErr *transport.APIError
	if !errors.As(err, &apiErr) || apiErr.IsRetryable() {
		return false
	}
	reason := shortError(err)
	m.mu.Lock()
	m.ready[name] = false
	m.failed[name] = reason
	m.mu.Unlock()
	log.Printf("transport %s disabled by permanent %s error: %v", name, phase, err)
	m.hub.notify(false, errorText("transport "+name+" unavailable: "+reason), nil)
	return true
}

func (m *transportManager) markPollUnavailable(name string, err error) bool {
	var apiErr *transport.APIError
	if !errors.As(err, &apiErr) || (apiErr.Code != 401 && apiErr.Code != 403) {
		return false
	}
	return m.markUnavailable(name, "poll", err)
}

func (m *transportManager) handshake(ctx context.Context, name string) error {
	fn := m.handshakes[name]
	if fn == nil {
		return fmt.Errorf("transport %q has no handshake", name)
	}
	return fn(ctx)
}

func (m *transportManager) startPoll(name string, gen uint64) {
	m.mu.Lock()
	if m.hub.cfg.TransportDisabled(name) || m.cancel[name] != nil || m.connectGen[name] != gen {
		m.mu.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(m.ctx)
	m.cancel[name] = cancel
	m.pollGen[name] = gen
	m.ready[name] = true
	m.mu.Unlock()
	go func() {
		defer m.finishPoll(name, gen)
		if name == "tg" {
			m.pollTelegram(ctx)
		} else {
			m.pollMAX(ctx)
		}
	}()
}

func (m *transportManager) finishPoll(name string, gen uint64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.pollGen[name] != gen {
		return
	}
	delete(m.cancel, name)
	delete(m.pollGen, name)
	if m.ctx.Err() == nil {
		m.ready[name] = false
	}
}

func (m *transportManager) stop(name string) {
	m.mu.Lock()
	m.ready[name] = false
	if cancel := m.connectCancel[name]; cancel != nil {
		cancel()
		delete(m.connectCancel, name)
		delete(m.connectGen, name)
	}
	if cancel := m.cancel[name]; cancel != nil {
		cancel()
		delete(m.cancel, name)
		delete(m.pollGen, name)
	}
	m.mu.Unlock()
}

func (m *transportManager) pollTelegram(ctx context.Context) {
	bot := m.hub.clients["tg"].(*tg.Client)
	offset := m.hub.out.TelegramOffset()
	backoff := time.Second
	for ctx.Err() == nil {
		updates, err := bot.GetUpdates(ctx, offset)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			if m.markPollUnavailable("tg", err) {
				return
			}
			log.Printf("tg getUpdates: %v (retry in %s)", err, backoff)
			if !sleepWithCtx(ctx, backoff) {
				return
			}
			if backoff < time.Minute {
				backoff *= 2
			}
			continue
		}
		backoff = time.Second
		for _, update := range updates {
			offset = update.UpdateID + 1
			msg := update.Message
			if msg.Text != "" {
				handleMessage(ctx, m.hub, m.hub.cfg, m.st, m.audit, m, transport.Message{
					Address:   transport.Address{Transport: "tg", ChatID: strconv.FormatInt(msg.Chat.ID, 10)},
					MessageID: strconv.FormatInt(msg.MessageID, 10), SenderID: msg.From.ID, Username: msg.From.Username, Text: msg.Text,
				})
			}
		}
		if len(updates) > 0 {
			_ = m.hub.out.SetTelegramOffset(offset)
		}
	}
}

func (m *transportManager) pollMAX(ctx context.Context) {
	bot := m.hub.clients["mx"].(*maxclient.Client)
	backoff := time.Second
	for ctx.Err() == nil {
		updates, err := bot.GetUpdates(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			if m.markPollUnavailable("mx", err) {
				return
			}
			log.Printf("mx getUpdates: %v (retry in %s)", err, backoff)
			if !sleepWithCtx(ctx, backoff) {
				return
			}
			if backoff < time.Minute {
				backoff *= 2
			}
			continue
		}
		backoff = time.Second
		for _, update := range updates {
			if msg, ok := maxInboundMessage(update); ok {
				handleMessage(ctx, m.hub, m.hub.cfg, m.st, m.audit, m, msg)
			}
		}
	}
}

func maxInboundMessage(update maxclient.Update) (transport.Message, bool) {
	if update.Type != "message_created" || update.Message.Body.Text == "" || update.Message.Recipient.ChatType != "dialog" {
		return transport.Message{}, false
	}
	return transport.Message{
		Address:   transport.Address{Transport: "mx", ChatID: strconv.FormatInt(update.Message.Sender.ID, 10)},
		MessageID: update.Message.Body.ID, SenderID: update.Message.Sender.ID,
		Username: update.Message.Sender.Username, Text: update.Message.Body.Text,
	}, true
}

func updateLifecycleText(marker restartMarker) string {
	if marker.From != "" && marker.To != "" {
		return "picoman updated " + marker.From + " -> " + marker.To
	}
	return "picoman " + version + " updated"
}

// notify reports whether the message was queued for at least one recipient.
func (h *transportHub) notify(html bool, text string, origin *transport.Message) bool {
	format := ""
	if html {
		format = "html"
	}
	originSent, queued := false, false
	enqueue := func(address transport.Address, replyTo string) {
		if err := h.out.EnqueueTo(address, replyTo, format, text); err != nil {
			log.Printf("enqueue notify transport=%s chat=%s: %v", address.Transport, address.ChatID, err)
			go h.criticalNotifyAddress(address, "outbox", err)
			return
		}
		queued = true
	}
	for _, address := range h.destinations() {
		replyTo := ""
		if origin != nil && address == origin.Address {
			replyTo = origin.MessageID
			originSent = true
		}
		enqueue(address, replyTo)
	}
	if origin != nil && !originSent {
		enqueue(origin.Address, origin.MessageID)
	}
	return queued
}

type actionMessage struct {
	address   transport.Address
	messageID string
	replyToID string
}

func sendActionStart(hub *transportHub, html bool, text string) []actionMessage {
	sent := make([]actionMessage, 0, len(hub.destinations()))
	for _, address := range hub.destinations() {
		msg, err := sendDirectMessage(hub.clients[address.Transport], address, "", html, text)
		if err != nil {
			log.Printf("send action start transport=%s chat=%s: %v", address.Transport, address.ChatID, err)
			sent = append(sent, actionMessage{address: address})
			continue
		}
		sent = append(sent, actionMessage{address: address, messageID: msg})
	}
	return sent
}

func sendActionReplyStart(client transport.Client, msg transport.Message, html bool, text string) []actionMessage {
	sent, err := sendDirectMessage(client, msg.Address, msg.MessageID, html, text)
	if err != nil {
		log.Printf("send action reply start transport=%s chat=%s: %v", msg.Address.Transport, msg.Address.ChatID, err)
		return nil
	}
	return []actionMessage{{address: msg.Address, messageID: sent, replyToID: msg.MessageID}}
}

func editActionMessages(hub *transportHub, messages []actionMessage, html bool, text string) {
	if len(messages) == 0 {
		return
	}
	for _, msg := range messages {
		client := hub.clients[msg.address.Transport]
		if msg.messageID == "" || client == nil {
			enqueueReplyTo(hub, msg.address, msg.replyToID, cmdReply{text: text, html: html})
			continue
		}
		if err := editDirectMessage(client, msg.address, msg.messageID, html, text); err != nil {
			log.Printf("edit action transport=%s chat=%s: %v", msg.address.Transport, msg.address.ChatID, err)
			enqueueReplyTo(hub, msg.address, msg.replyToID, cmdReply{text: text, html: html})
		}
	}
}

func sendDirectMessage(client transport.Client, address transport.Address, replyToID string, html bool, text string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	format := ""
	if html {
		format = "html"
	}
	return client.Send(ctx, address.ChatID, replyToID, text, format)
}

func editDirectMessage(client transport.Client, address transport.Address, messageID string, html bool, text string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	format := ""
	if html {
		format = "html"
	}
	return client.Edit(ctx, address.ChatID, messageID, text, format)
}

func criticalNotifyConfigured(cfg *config.Config, clients map[string]transport.Client, name string, err error) {
	h := &transportHub{cfg: cfg, clients: clients}
	h.criticalNotify(name, err)
}

// criticalNotifyUser sends a direct (non-outbox) message and retries forever.
// Used only when the outbox itself failed and we need to bypass it.
func (h *transportHub) criticalNotify(name string, err error) {
	var wg sync.WaitGroup
	for _, address := range h.destinations() {
		wg.Add(1)
		go func(address transport.Address) {
			defer wg.Done()
			h.criticalNotifyAddress(address, name, err)
		}(address)
	}
	wg.Wait()
}

func (h *transportHub) criticalNotifyAddress(address transport.Address, name string, err error) {
	text := "❌ " + name + " error: " + shortError(err)
	for {
		if h.cfg != nil && h.cfg.TransportDisabled(address.Transport) {
			return
		}
		if h.available != nil && !h.available(address.Transport) {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		_, sendErr := h.clients[address.Transport].Send(ctx, address.ChatID, "", text, "")
		cancel()
		if sendErr == nil {
			return
		}
		log.Printf("critical notify failed transport=%s chat=%s: %v", address.Transport, address.ChatID, sendErr)
		time.Sleep(criticalRetryDelay)
	}
}

// defaultAskpassCommand is used when neither key_passphrase nor
// key_passphrase_command is configured. It prompts on /dev/tty with echo
// disabled and prints the passphrase to stdout. Works for `picoman unseal`
// invoked from a terminal; fails when no tty is attached (daemon under
// systemd-user). Users can override by setting key_passphrase_command.
const defaultAskpassCommand = `stty -echo </dev/tty && ` +
	`trap 'stty echo </dev/tty' EXIT INT TERM && ` +
	`printf 'picoman passphrase: ' >/dev/tty && ` +
	`IFS= read -r p </dev/tty && ` +
	`printf '\n' >/dev/tty && ` +
	`printf %s "$p"`

// configuredUnseal returns the passphrase from config: key_passphrase if set,
// otherwise key_passphrase_command's stdout. Both fields populated at once is
// rejected at config-load time, so at most one source is consulted here.
// Returns ("", nil) when neither is set — the caller decides whether to fall
// back to an interactive prompt.
func configuredUnseal(ctx context.Context, cfg *config.Config) (string, error) {
	if cfg.KeyPassphrase != "" {
		return cfg.KeyPassphrase, nil
	}
	cmdline := strings.TrimSpace(cfg.KeyPassphraseCommand)
	if cmdline == "" {
		return "", nil
	}
	return runUnsealCommand(ctx, cmdline)
}

// interactiveUnseal returns the passphrase from configuredUnseal, and if
// nothing is configured runs the default tty-prompt command. Used by CLI
// when no arg/pipe is supplied. If the default prompt fails because no tty
// is available, returns a plain "no controlling terminal" error instead of
// the raw shell output.
func interactiveUnseal(ctx context.Context, cfg *config.Config) (string, error) {
	if p, err := configuredUnseal(ctx, cfg); err != nil || p != "" {
		return p, err
	}
	p, err := runUnsealCommand(ctx, defaultAskpassCommand)
	if err != nil {
		return "", fmt.Errorf("no controlling terminal for default unseal prompt; set key_passphrase or key_passphrase_command")
	}
	return p, nil
}

// startupAutoUnseal performs the configured auto-unseal in the background.
// Daemon-startup has no tty, so the default-askpass fallback is intentionally
// skipped here — if nothing is configured the daemon stays sealed silently.
func startupAutoUnseal(ctx context.Context, cfg *config.Config, st *agent.State, hub *transportHub) {
	passphrase, err := configuredUnseal(ctx, cfg)
	if err != nil {
		hub.notify(false, errorText("unseal failed: "+err.Error()), nil)
		return
	}
	if passphrase == "" {
		return
	}
	if err := st.Unseal(passphrase); err != nil {
		hub.notify(false, errorText("unseal failed: "+err.Error()), nil)
		return
	}
	hub.notify(false, unsealText(), nil)
	startupDeveloperAutoUnlock(cfg, st, hub)
}

func startupDeveloperAutoUnlock(cfg *config.Config, st *agent.State, hub *transportHub) {
	ttl, ok := developerAutoUnlockTTL(cfg)
	if !ok {
		return
	}
	if err := st.Unlock(ttl); err != nil {
		hub.notify(false, errorText("unlock failed: "+err.Error()), nil)
		return
	}
	hub.notify(false, unlockedText(st), nil)
}

func developerAutoUnlockTTL(cfg *config.Config) (time.Duration, bool) {
	if strings.TrimSpace(cfg.DeveloperDir) == "" {
		return 0, false
	}
	return config.MaxTTL(cfg), true
}

func runUnsealCommand(ctx context.Context, cmdline string) (string, error) {
	cmd := exec.CommandContext(ctx, "sh", "-c", cmdline)
	// Inherit stdin so interactive helpers (askpass-tty, pinentry,
	// systemd-ask-password) can talk to the user's terminal when one exists.
	cmd.Stdin = os.Stdin
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg != "" {
			return "", fmt.Errorf("unseal command: %w: %s", err, msg)
		}
		return "", fmt.Errorf("unseal command: %w", err)
	}
	return strings.TrimRight(stdout.String(), "\r\n"), nil
}

// sleepWithCtx waits for d or until ctx is cancelled. Returns false if cancelled.
func sleepWithCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-ctx.Done():
		return false
	}
}

func shortError(err error) string {
	text := strings.TrimSpace(fmt.Sprint(err))
	runes := []rune(text)
	if len(runes) > 300 {
		text = string(runes[:300]) + "..."
	}
	return text
}

func flushOutbox(out *outbox.Store) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	out.Flush(ctx)
}

func watchUnlockExpiry(ctx context.Context, st *agent.State, hub *transportHub, audit *auditState) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}

		global, hosts := st.LockExpired(time.Now())
		if global {
			notifyLockState(hub, audit, "🔒 locked", nil)
		}
		for _, host := range hosts {
			notifyLockState(hub, audit, "🔒 "+host+" locked", nil)
		}
	}
}

type cmdCtx struct {
	ctx    context.Context
	cfg    *config.Config
	st     *agent.State
	audit  *auditState
	bot    *tg.Client
	hub    *transportHub
	mgr    *transportManager
	origin *transport.Message
}

type cmdReply struct {
	text string
	html bool
}

type cmdHandler func(c cmdCtx, fields []string) (cmdReply, error)

type cmdEntry struct {
	fn    cmdHandler
	async bool
}

const builtinAllGroup = "all"
const maxParallelGroupRuns = 16

var commands map[string]cmdEntry

func init() {
	commands = map[string]cmdEntry{
		"start":      {fn: cmdHelp},
		"help":       {fn: cmdHelp},
		"status":     {fn: cmdStatus},
		"hosts":      {fn: cmdHosts},
		"host":       {fn: cmdHost},
		"groups":     {fn: cmdGroupList},
		"group":      {fn: cmdGroup},
		"unseal":     {fn: cmdUnseal, async: true},
		"unlock":     {fn: cmdUnlock},
		"seal":       {fn: cmdSeal},
		"lock":       {fn: cmdLock},
		"update":     {fn: cmdUpdate, async: true},
		"run":        {fn: cmdRun, async: true},
		"get":        {fn: cmdGet, async: true},
		"put":        {fn: cmdPut, async: true},
		"loglevel":   {fn: cmdLogLevel},
		"digest":     {fn: cmdDigest},
		"menu":       {fn: cmdMenu, async: true},
		"transports": {fn: cmdTransports},
	}
}

func handleMessage(ctx context.Context, hub *transportHub, cfg *config.Config, st *agent.State, audit *auditState, mgr *transportManager, msg transport.Message) {
	allowed := config.AllowedSet(cfg)
	if msg.Address.Transport == "mx" {
		allowed = config.MaxAllowedSet(cfg)
	}
	if !allowed[msg.SenderID] {
		// Silent drop: replying "denied" leaks bot existence to anyone who
		// pings the chat. Journal record is enough for forensics.
		log.Printf("deny transport=%s user=%d username=%s command=%q", msg.Address.Transport, msg.SenderID, msg.Username, logCommandName(msg.Text))
		return
	}

	fields := strings.Fields(strings.TrimSpace(msg.Text))
	if len(fields) == 0 {
		return
	}
	name, fields := normalizeCommandFields(fields)

	if isVersionCommand(name) {
		go handleInstallVersionMessage(hub, msg, tagFromVersionCommand(name))
		return
	}

	entry, ok := commands[name]
	if !ok {
		enqueueReply(hub, msg, cmdReply{text: warningText("unknown command\n\n" + botHelpText())})
		return
	}

	commandCtx := inboundCommandContext(ctx, mgr)
	c := cmdCtx{ctx: commandCtx, cfg: cfg, st: st, audit: audit, bot: func() *tg.Client { v, _ := hub.clients["tg"].(*tg.Client); return v }(), hub: hub, mgr: mgr, origin: &msg}
	run := func() {
		reply, err := entry.fn(c, fields)
		logCommand(msg, err)
		if reply.text == "" && err != nil {
			reply.text = errorText(err.Error())
		}
		enqueueReply(hub, msg, reply)
	}
	if entry.async {
		if start := commandStartText(name, fields); start != "" {
			go func() {
				startedCh := make(chan []actionMessage, 1)
				go func() {
					startedCh <- sendActionReplyStart(hub.clients[msg.Address.Transport], msg, true, start)
				}()
				reply, err := entry.fn(c, fields)
				logCommand(msg, err)
				if reply.text == "" && err != nil {
					reply.text = errorText(err.Error())
				}
				started := <-startedCh
				if len(started) > 0 {
					editActionMessages(hub, started, reply.html, reply.text)
					return
				}
				enqueueReply(hub, msg, reply)
			}()
			return
		}
		go run()
		return
	}
	run()
}

func inboundCommandContext(sourceCtx context.Context, mgr *transportManager) context.Context {
	if mgr != nil {
		return mgr.ctx
	}
	return sourceCtx
}

func commandStartText(name string, fields []string) string {
	if (name == "run" || name == "get" || name == "put") && len(fields) >= 3 {
		return "..."
	}
	return ""
}

func logCommand(msg transport.Message, err error) {
	name := logCommandName(msg.Text)
	if err != nil {
		log.Printf("command error transport=%s user=%d command=%q err=%v", msg.Address.Transport, msg.SenderID, name, err)
		return
	}
	log.Printf("command ok transport=%s user=%d command=%q", msg.Address.Transport, msg.SenderID, name)
}

func logCommandName(text string) string {
	fields := strings.Fields(strings.TrimSpace(text))
	if len(fields) == 0 {
		return ""
	}
	name, _ := normalizeCommandFields(fields)
	return name
}

func enqueueReply(hub *transportHub, msg transport.Message, r cmdReply) {
	enqueueReplyTo(hub, msg.Address, msg.MessageID, r)
}

func enqueueReplyTo(hub *transportHub, address transport.Address, replyToID string, r cmdReply) {
	if r.text == "" {
		return
	}
	format := ""
	if r.html {
		format = "html"
	}
	err := hub.out.EnqueueTo(address, replyToID, format, r.text)
	if err != nil {
		log.Printf("enqueue reply: %v", err)
		go hub.criticalNotifyAddress(address, "outbox", err)
	}
}

func cmdHelp(_ cmdCtx, _ []string) (cmdReply, error) {
	return cmdReply{text: infoText(botHelpText())}, nil
}

func cmdStatus(c cmdCtx, _ []string) (cmdReply, error) {
	return cmdReply{text: infoText(statusText(c.st))}, nil
}

func cmdTransports(c cmdCtx, fields []string) (cmdReply, error) {
	if c.mgr == nil {
		return cmdReply{}, errors.New("transport manager unavailable")
	}
	if len(fields) == 1 {
		return cmdReply{text: transportsText(c.cfg, c.hub.clients, c.mgr)}, nil
	}
	if len(fields) != 3 {
		return cmdReply{}, errors.New("usage: transports [on|off <tg|max>]")
	}
	action, name := strings.ToLower(fields[1]), strings.ToLower(fields[2])
	if name == "max" || name == "telegram" {
		if name == "max" {
			name = "mx"
		} else {
			name = "tg"
		}
	}
	if c.hub.clients[name] == nil {
		return cmdReply{}, fmt.Errorf("transport %q is not configured", name)
	}
	c.mgr.toggleMu.Lock()
	defer c.mgr.toggleMu.Unlock()
	disabled := c.cfg.DisabledTransportNames()
	switch action {
	case "on":
		disabled = withoutString(disabled, name)
		if err := c.cfg.SetDisabledTransports(disabled); err != nil {
			return cmdReply{}, err
		}
		c.mgr.start(name)
	case "off":
		if c.origin != nil && c.origin.Address.Transport == name {
			return cmdReply{}, errors.New("cannot disable the transport carrying this command")
		}
		if !c.cfg.TransportDisabled(name) && enabledTransportCount(c.cfg, c.hub.clients) <= 1 {
			return cmdReply{}, errors.New("cannot disable the last enabled transport")
		}
		if !containsString(disabled, name) {
			disabled = append(disabled, name)
		}
		if err := c.cfg.SetDisabledTransports(disabled); err != nil {
			return cmdReply{}, err
		}
		c.mgr.stop(name)
	default:
		return cmdReply{}, errors.New("usage: transports [on|off <tg|max>]")
	}
	return cmdReply{text: transportsText(c.cfg, c.hub.clients, c.mgr)}, nil
}

func transportsText(cfg *config.Config, clients map[string]transport.Client, mgr *transportManager) string {
	lines := []string{"Transports:"}
	for _, name := range []string{"tg", "mx"} {
		if clients[name] == nil {
			continue
		}
		state := "on"
		if cfg.TransportDisabled(name) {
			state = "off"
		} else if mgr != nil {
			if mgr.failure(name) != "" {
				state = "unavailable"
			} else if !mgr.isReady(name) {
				state = "connecting"
			}
		}
		lines = append(lines, "  "+name+" — "+state)
	}
	return strings.Join(lines, "\n")
}

func enabledTransportCount(cfg *config.Config, clients map[string]transport.Client) int {
	n := 0
	for name := range clients {
		if !cfg.TransportDisabled(name) {
			n++
		}
	}
	return n
}

func containsString(values []string, value string) bool {
	for _, item := range values {
		if item == value {
			return true
		}
	}
	return false
}

func withoutString(values []string, value string) []string {
	result := values[:0]
	for _, item := range values {
		if item != value {
			result = append(result, item)
		}
	}
	return result
}

func cmdHostList(c cmdCtx, _ []string) (cmdReply, error) {
	return cmdReply{text: infoText(hostsText(c.cfg)), html: true}, nil
}

func cmdHosts(c cmdCtx, fields []string) (cmdReply, error) {
	if len(fields) == 1 || fields[1] == "list" {
		return cmdHostList(c, fields)
	}
	return cmdReply{}, errors.New("usage: hosts")
}

func cmdHost(c cmdCtx, fields []string) (cmdReply, error) {
	if len(fields) < 2 {
		return cmdReply{}, errors.New(hostCommandsHelp())
	}
	switch fields[1] {
	case "list":
		if len(fields) != 2 {
			return cmdReply{}, errors.New("usage: host list")
		}
		return cmdHostList(c, fields)
	case "info":
		return cmdHostInfo(c, fields[2:])
	case "note":
		text, err := setHostNote(fields[2:], c.cfg)
		if err != nil {
			return cmdReply{html: true}, err
		}
		return cmdReply{text: text, html: true}, nil
	case "set":
		text, err := setHostField(fields[2:], c.cfg)
		if err != nil {
			return cmdReply{html: true}, err
		}
		return cmdReply{text: text, html: true}, nil
	case "add":
		return hostAdd(c.cfg, fields[2:])
	case "rm", "remove":
		text, err := removeHost(fields[2:], c.cfg)
		if err != nil {
			return cmdReply{html: true}, err
		}
		return cmdReply{text: text, html: true}, nil
	default:
		return cmdReply{}, errors.New(hostCommandsHelp())
	}
}

func cmdHostInfo(c cmdCtx, fields []string) (cmdReply, error) {
	if len(fields) != 1 {
		return cmdReply{}, errors.New("usage: host info <name>")
	}
	name := fields[0]
	target, ok := c.cfg.Target(name)
	if !ok {
		return cmdReply{text: "❌ unknown host " + hostNameText(name), html: true}, fmt.Errorf("unknown host %q", name)
	}
	return cmdReply{text: infoText(hostText(name, target)), html: true}, nil
}

func cmdGroupList(c cmdCtx, fields []string) (cmdReply, error) {
	if len(fields) == 1 || fields[1] == "list" {
		return cmdReply{text: infoText(groupsText(c.cfg)), html: true}, nil
	}
	return cmdReply{}, errors.New("usage: groups")
}

func cmdGroup(c cmdCtx, fields []string) (cmdReply, error) {
	if len(fields) < 2 {
		return cmdReply{}, errors.New(groupCommandsHelp())
	}
	switch fields[1] {
	case "list":
		if len(fields) != 2 {
			return cmdReply{}, errors.New("usage: group list")
		}
		return cmdGroupList(c, fields)
	case "info":
		return cmdGroupInfo(c, fields[2:])
	case "add":
		return cmdGroupModify(c, "add", fields[2:])
	case "rm", "remove":
		return cmdGroupModify(c, "remove", fields[2:])
	}
	return cmdReply{}, errors.New(groupCommandsHelp())
}

func cmdGroupInfo(c cmdCtx, fields []string) (cmdReply, error) {
	if len(fields) != 1 {
		return cmdReply{}, errors.New("usage: group info <target-expression>")
	}
	text, err := groupInfoText(c.cfg, fields[0], true)
	if err != nil {
		return cmdReply{}, err
	}
	return cmdReply{text: infoText(text), html: true}, nil
}

func cmdGroupModify(c cmdCtx, action string, fields []string) (cmdReply, error) {
	if len(fields) != 2 {
		return cmdReply{}, errors.New("usage: group " + action + " @<group> <host>")
	}
	group, err := parseGroupSelector(fields[0])
	if err != nil {
		return cmdReply{}, err
	}
	if group == builtinAllGroup {
		return cmdReply{}, errors.New("cannot modify built-in group @all")
	}
	host := fields[1]
	switch action {
	case "add":
		if _, err := c.cfg.AddHostGroup(host, group); err != nil {
			return cmdReply{}, err
		}
		return cmdReply{text: successText("group @" + html.EscapeString(group) + "\nadded " + hostNameText(host)), html: true}, nil
	case "remove":
		if _, err := c.cfg.RemoveHostGroup(host, group); err != nil {
			return cmdReply{}, err
		}
		return cmdReply{text: successText("group @" + html.EscapeString(group) + "\nremoved " + hostNameText(host)), html: true}, nil
	default:
		return cmdReply{}, errors.New("usage: group add @<group> <host> | group remove @<group> <host>")
	}
}

func hostAdd(cfg *config.Config, args []string) (cmdReply, error) {
	switch len(args) {
	case 0:
		line, err := hostBootstrapLine(cfg, "")
		if err != nil {
			return cmdReply{}, err
		}
		return cmdReply{text: "<pre><code>" + html.EscapeString(line) + "</code></pre>", html: true}, nil
	case 1:
		if !config.ValidName(args[0]) {
			return cmdReply{}, fmt.Errorf("bad host name %q", args[0])
		}
		line, err := hostBootstrapLine(cfg, args[0])
		if err != nil {
			return cmdReply{}, err
		}
		return cmdReply{text: "<pre><code>" + html.EscapeString(line) + "</code></pre>", html: true}, nil
	default:
		text, err := addHostFromFields(args, cfg)
		if err != nil {
			return cmdReply{html: true}, err
		}
		return cmdReply{text: text, html: true}, nil
	}
}

var menuCommands = []tg.BotCommand{
	{Command: "status", Description: "\u0441\u043e\u0441\u0442\u043e\u044f\u043d\u0438\u0435"},
	{Command: "unlock", Description: "\u0440\u0430\u0437\u0431\u043b\u043e\u043a\u0438\u0440\u043e\u0432\u0430\u0442\u044c (5m)"},
	{Command: "unlock_max", Description: "\u0440\u0430\u0437\u0431\u043b\u043e\u043a\u0438\u0440\u043e\u0432\u0430\u0442\u044c (max)"},
	{Command: "digest", Description: "\u0441\u0432\u043e\u0434\u043a\u0430"},
	{Command: "transports", Description: "\u0442\u0440\u0430\u043d\u0441\u043f\u043e\u0440\u0442\u044b"},
	{Command: "lock", Description: "\u0437\u0430\u0431\u043b\u043e\u043a\u0438\u0440\u043e\u0432\u0430\u0442\u044c"},
}

func cmdMenu(c cmdCtx, _ []string) (cmdReply, error) {
	if c.origin != nil && c.origin.Address.Transport != "tg" {
		return cmdReply{}, errors.New("menu is available only in Telegram")
	}
	if c.bot == nil {
		return cmdReply{}, errors.New("Telegram transport is not configured")
	}
	if err := c.bot.SetMyCommands(c.ctx, menuCommands); err != nil {
		return cmdReply{}, err
	}
	return cmdReply{text: "\u2705 menu set"}, nil
}

func cmdUnlock(c cmdCtx, fields []string) (cmdReply, error) {
	text, err := handleUnlock(fields, c.cfg, c.st)
	if err == nil && c.hub != nil {
		c.hub.notify(false, text, c.origin)
		return cmdReply{}, nil
	}
	return cmdReply{text: text}, err
}

func cmdUnseal(c cmdCtx, _ []string) (cmdReply, error) {
	// Telegram has no tty for prompting, so fall back to configuredUnseal
	// only — no default askpass-tty.
	passphrase, err := configuredUnseal(c.ctx, c.cfg)
	if err != nil {
		return cmdReply{}, err
	}
	if passphrase == "" {
		return cmdReply{}, errors.New("no key_passphrase or key_passphrase_command configured")
	}
	if err := c.st.Unseal(passphrase); err != nil {
		return cmdReply{}, err
	}
	text := unsealText()
	if c.hub != nil {
		c.hub.notify(false, text, c.origin)
		return cmdReply{}, nil
	}
	return cmdReply{text: text}, nil
}

func cmdSeal(c cmdCtx, _ []string) (cmdReply, error) {
	c.st.Seal()
	if c.hub != nil {
		notifyLockState(c.hub, c.audit, "⚪ sealed", c.origin)
		return cmdReply{}, nil
	}
	return cmdReply{text: "⚪ sealed"}, nil
}

func cmdLock(c cmdCtx, fields []string) (cmdReply, error) {
	text := "🔒 locked"
	switch len(fields) {
	case 1:
		c.st.Lock()
	case 2:
		if !c.st.LockHost(fields[1]) {
			return cmdReply{}, fmt.Errorf("%q has no own unlock", fields[1])
		}
		text = "🔒 " + fields[1] + " locked"
	default:
		return cmdReply{}, errors.New("usage: /lock [host]")
	}
	if c.hub != nil {
		notifyLockState(c.hub, c.audit, text, c.origin)
		return cmdReply{}, nil
	}
	return cmdReply{text: text}, nil
}

func cmdUpdate(_ cmdCtx, _ []string) (cmdReply, error) {
	text, err := updateText()
	if err != nil {
		return cmdReply{}, err
	}
	return cmdReply{text: infoText(text), html: true}, nil
}

func cmdRun(c cmdCtx, fields []string) (cmdReply, error) {
	output, command, _, _, sshFailed, err := handleRun(c.ctx, c.cfg, c.st, fields)
	if command == "" {
		return cmdReply{html: true}, err
	}
	// Transport-level failures: ssh couldn't run at all, or returned 255
	// (its own signal for connect/auth/protocol error) on the target or any
	// group host. Everything else is the remote command's own exit code —
	// propagate transparently.
	if err != nil {
		return cmdReply{text: chatRunText(output, err.Error()), html: true}, err
	}
	if sshFailed {
		return cmdReply{text: chatRunText(output, "ssh: exit status 255 (connect/auth/protocol)"), html: true}, errors.New("ssh: exit status 255")
	}
	return cmdReply{text: chatRunText(output, ""), html: true}, nil
}

func cmdGet(c cmdCtx, fields []string) (cmdReply, error) {
	return chatTransferReply(handleGet(c.ctx, c.cfg, c.st, fields))
}

func cmdPut(c cmdCtx, fields []string) (cmdReply, error) {
	return chatTransferReply(handlePut(c.ctx, c.cfg, c.st, fields))
}

func chatTransferReply(err error) (cmdReply, error) {
	if err != nil {
		return cmdReply{text: errorText(err.Error())}, err
	}
	return cmdReply{text: "✅"}, nil
}

func cmdLogLevel(c cmdCtx, fields []string) (cmdReply, error) {
	if len(fields) != 2 {
		return cmdReply{}, errors.New("usage: loglevel <" + config.LogLevels + ">")
	}
	level := fields[1]
	if err := setLogLevel(c.cfg, c.audit, level); err != nil {
		return cmdReply{}, err
	}
	c.audit.sendDigest(c.hub, c.origin, time.Now(), false)
	c.hub.notify(false, "⚙️ loglevel "+level, c.origin)
	return cmdReply{}, nil
}

func cmdDigest(c cmdCtx, _ []string) (cmdReply, error) {
	c.audit.sendDigest(c.hub, c.origin, time.Now(), true)
	return cmdReply{}, nil
}

func setLogLevel(cfg *config.Config, audit *auditState, level string) error {
	if !config.ValidLogLevel(level) {
		return errors.New("bad loglevel")
	}
	if cfg != nil {
		if err := cfg.SetLogLevel(level); err != nil {
			return fmt.Errorf("save loglevel: %w", err)
		}
	}
	if audit != nil {
		audit.SetLogLevel(level)
	}
	return nil
}

func commandName(s string) string {
	return strings.TrimLeft(strings.ToLower(s), "/")
}

func normalizeCommandFields(fields []string) (string, []string) {
	name := commandName(fields[0])
	if isVersionCommand(name) {
		return name, fields
	}
	parts := strings.Split(name, "_")
	if len(parts) == 1 {
		return name, fields
	}
	if _, ok := commands[parts[0]]; !ok {
		return name, fields
	}
	normalized := make([]string, 0, len(parts)+len(fields)-1)
	normalized = append(normalized, "/"+parts[0])
	normalized = append(normalized, parts[1:]...)
	normalized = append(normalized, fields[1:]...)
	return parts[0], normalized
}

func botHelpText() string {
	return strings.TrimSpace(`
commands:
/unseal
/unlock 5m
/unlock
/unlock_1h
/unlock_max
/unlock <target> [5m|max]
/seal
/lock
/lock <host>
/status
/update
/host list
/host info <name>
/host note <name> [note]
/host set <name> remote_work_dir [path]
/host add
/host remove <name>
/groups
/group list
/group info <target-expression>
/group add @<group> <host>
/group remove @<group> <host>
/run <target> <command>
/get <target> <remote-file> [local-file]
/put <target> <local-file> [remote-file]
/loglevel <` + config.LogLevels + `>
/digest
/transports
/transports on|off <tg|max>
/menu
`)
}

// handleUnlock serves /unlock [ttl] for every target and
// /unlock <target> [ttl] for the named hosts only.
func handleUnlock(fields []string, cfg *config.Config, st *agent.State) (string, error) {
	var target, ttlArg string
	switch len(fields) {
	case 1:
	case 2:
		if _, err := time.ParseDuration(fields[1]); err == nil || fields[1] == "max" {
			ttlArg = fields[1]
		} else {
			target = fields[1]
		}
	case 3:
		target, ttlArg = fields[1], fields[2]
	default:
		return "", errors.New("usage: /unlock [target] [5m]")
	}
	maxTTL := config.MaxTTL(cfg)
	if target != "" {
		maxTTL = config.MaxHostTTL(cfg)
	}
	ttl := 5 * time.Minute
	if ttlArg == "max" {
		ttl = maxTTL
	} else if ttlArg != "" {
		var err error
		if ttl, err = time.ParseDuration(ttlArg); err != nil {
			return "", fmt.Errorf("bad ttl: %w", err)
		}
	}

	if target == "" {
		if err := st.Unlock(ttl); err != nil {
			return "", err
		}
		return unlockedText(st), nil
	}
	hosts := []string{target}
	if isTargetExpr(target) {
		var err error
		if hosts, err = hostsForTargetExpr(cfg, target); err != nil {
			return "", err
		}
		if len(hosts) == 0 {
			return "", fmt.Errorf("target expression %q is empty", target)
		}
	} else if _, ok := cfg.Target(target); !ok {
		return "", fmt.Errorf("unknown target %q", target)
	}
	if err := st.UnlockHosts(hosts, ttl); err != nil {
		return "", err
	}
	return hostsUnlockedText(st, hosts), nil
}

func hostsUnlockedText(st *agent.State, hosts []string) string {
	until := st.HostUntil()
	lines := make([]string, 0, len(hosts))
	for _, host := range hosts {
		lines = append(lines, "🟡 "+host+" unlocked ("+leftText(until[host])+")")
	}
	return strings.Join(lines, "\n")
}

func unlockedText(st *agent.State) string {
	return "🟡 unlocked (" + leftText(st.Until()) + ")"
}

func statusText(st *agent.State) string {
	var lines []string
	lines = append(lines, "picoman "+version)
	if st.Sealed() {
		lines = append(lines, "⚪ sealed")
	} else {
		lines = append(lines, "🟡 unsealed")
	}
	if st.IsUnlocked() {
		lines = append(lines, "🟡 unlocked ("+leftText(st.Until())+")")
	} else {
		lines = append(lines, "🔒 locked")
	}
	until := st.HostUntil()
	hosts := make([]string, 0, len(until))
	for host := range until {
		hosts = append(hosts, host)
	}
	sort.Strings(hosts)
	for _, host := range hosts {
		if time.Now().Before(until[host]) {
			lines = append(lines, "🟡 "+host+" unlocked ("+leftText(until[host])+")")
		}
	}
	return strings.Join(lines, "\n")
}

func leftText(until time.Time) string {
	left := time.Until(until)
	if left <= 0 {
		return "0s left"
	}
	seconds := int((left + time.Second - time.Nanosecond) / time.Second)
	if seconds <= 60 {
		return fmt.Sprintf("%ds left", seconds)
	}
	minutes := seconds / 60
	seconds %= 60
	if minutes < 60 {
		if seconds == 0 {
			return fmt.Sprintf("%dm left", minutes)
		}
		return fmt.Sprintf("%dm %ds left", minutes, seconds)
	}
	hours := minutes / 60
	minutes %= 60
	if minutes == 0 {
		return fmt.Sprintf("%dh left", hours)
	}
	return fmt.Sprintf("%dh %dm left", hours, minutes)
}

func hostsText(cfg *config.Config) string {
	targets := cfg.AllTargets()
	if len(targets) == 0 {
		return "host list empty"
	}
	names := make([]string, 0, len(targets))
	for name := range targets {
		names = append(names, name)
	}
	sort.Strings(names)
	lines := []string{"host list"}
	for _, name := range names {
		lines = append(lines, hostListLine(name, targets[name]))
	}
	return strings.Join(lines, "\n")
}

func hostListLine(name string, target config.Target) string {
	text := "- " + hostNameText(name)
	if target.Note != "" {
		text += " (" + html.EscapeString(target.Note) + ")"
	}
	return text
}

func hostText(name string, target config.Target) string {
	port := target.Port
	if port == 0 {
		port = 22
	}
	state := ""
	if target.Disabled {
		state = "\ndisabled"
	}
	note := ""
	if target.Note != "" {
		note = "\n" + html.EscapeString(target.Note)
	}
	groups := ""
	if len(target.Groups) > 0 {
		escaped := make([]string, 0, len(target.Groups))
		for _, group := range target.Groups {
			escaped = append(escaped, "@"+html.EscapeString(group))
		}
		groups = "\ngroups: " + strings.Join(escaped, ", ")
	}
	remoteWorkDir := ""
	if target.RemoteWorkDir != "" {
		remoteWorkDir = "\nremote_work_dir: " + html.EscapeString(target.RemoteWorkDir)
	}
	return fmt.Sprintf("%s\n%s@%s:%d%s",
		hostNameText(name),
		html.EscapeString(target.User),
		html.EscapeString(target.Host),
		port,
		state+note+groups+remoteWorkDir,
	)
}

func groupsText(cfg *config.Config) string {
	names := cfg.GroupNames()
	lines := []string{"groups list", "- @all"}
	for _, name := range names {
		if name == builtinAllGroup {
			continue
		}
		lines = append(lines, "- @"+html.EscapeString(name))
	}
	return strings.Join(lines, "\n")
}

func groupText(cfg *config.Config, group string) string {
	names := groupHosts(cfg, group)
	if len(names) == 0 {
		return "group @" + html.EscapeString(group) + " empty"
	}
	lines := []string{"group @" + html.EscapeString(group)}
	for _, name := range names {
		lines = append(lines, "- "+hostNameText(name))
	}
	return strings.Join(lines, "\n")
}

func groupInfoText(cfg *config.Config, selector string, htmlOutput bool) (string, error) {
	if strings.HasPrefix(selector, "@") && !strings.ContainsAny(selector, ",+^") {
		group, err := parseGroupSelector(selector)
		if err != nil {
			return "", err
		}
		if htmlOutput {
			return groupText(cfg, group), nil
		}
		return plainGroupText(cfg, group), nil
	}
	names, err := hostsForTargetExpr(cfg, selector)
	if err != nil {
		return "", err
	}
	header := "group expression " + selector
	if htmlOutput {
		header = "group expression " + html.EscapeString(selector)
	}
	if len(names) == 0 {
		return header + " empty", nil
	}
	lines := []string{header}
	for _, name := range names {
		if htmlOutput {
			lines = append(lines, "- "+hostNameText(name))
		} else {
			lines = append(lines, "- "+name)
		}
	}
	return strings.Join(lines, "\n"), nil
}

func plainGroupText(cfg *config.Config, group string) string {
	names := groupHosts(cfg, group)
	if len(names) == 0 {
		return "group @" + group + " empty"
	}
	lines := []string{"group @" + group}
	for _, name := range names {
		lines = append(lines, "- "+name)
	}
	return strings.Join(lines, "\n")
}

func groupHosts(cfg *config.Config, group string) []string {
	if group != builtinAllGroup {
		return cfg.HostsInGroup(group)
	}
	targets := cfg.AllTargets()
	names := make([]string, 0, len(targets))
	for name, target := range targets {
		if !target.Disabled {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names
}

func hostBootstrapLine(cfg *config.Config, name string) (string, error) {
	data, err := os.ReadFile(cfg.KeyPath + ".pub")
	if err != nil {
		return "", err
	}
	pub := strings.TrimSpace(string(data))
	if pub == "" {
		return "", errors.New("empty public key")
	}
	if name == "" {
		name = "HOSTNAME"
	}
	return strings.Join([]string{
		"pub=" + shellQuote(pub) + " && \\",
		"mkdir -p ~/.ssh && \\",
		"chmod 700 ~/.ssh && \\",
		"touch ~/.ssh/authorized_keys && \\",
		"(grep -qxF \"$pub\" ~/.ssh/authorized_keys || printf '%s\\n' \"$pub\" >> ~/.ssh/authorized_keys) && \\",
		"chmod 600 ~/.ssh/authorized_keys && \\",
		"ip=$(hostname -I 2>/dev/null | awk '{print $1}') && \\",
		"([ -n \"$ip\" ] || { echo 'IPv4 address not found' >&2; exit 1; }) && \\",
		"user=$(id -un) && \\",
		"for key_file in ed25519 ecdsa rsa; do key_file=/etc/ssh/ssh_host_${key_file}_key.pub; if [ -r \"$key_file\" ]; then break; fi; done && \\",
		"([ -r \"$key_file\" ] || { echo 'SSH host public key not found' >&2; exit 1; }) && \\",
		"key=$(awk '{print $1\" \"$2}' \"$key_file\") && \\",
		"fingerprint=$(ssh-keygen -lf \"$key_file\" | awk '{print $2}') && \\",
		"printf '# host key %s\\nhost add " + shellQuote(name) + " %s@%s:22 %s\\n' \"$fingerprint\" \"$user\" \"$ip\" \"$key\"",
	}, "\n"), nil
}

func addHostFromFields(fields []string, cfg *config.Config) (string, error) {
	if len(fields) != 4 {
		return "", errors.New("usage: host add <name> <user>@<host>:<port> <keytype> <key>")
	}
	name := fields[0]
	user, host, port, err := parseTargetAddress(fields[1])
	if err != nil {
		return "", err
	}
	publicKey := fields[2] + " " + fields[3]
	if _, err := publicKeyFingerprint(publicKey); err != nil {
		return "", err
	}
	existing, _ := cfg.Target(name)
	target := config.Target{
		User:          user,
		Host:          host,
		Port:          port,
		PublicKey:     publicKey,
		RemoteWorkDir: existing.RemoteWorkDir,
		Note:          existing.Note,
		Groups:        existing.Groups,
	}
	if err := cfg.UpsertTarget(name, target); err != nil {
		return "", err
	}
	fp, _ := publicKeyFingerprint(publicKey)
	return successText("host added\n" +
		hostNameText(name) + "\n" +
		fmt.Sprintf("%s@%s:%d\n%s",
			html.EscapeString(user),
			html.EscapeString(host),
			port,
			html.EscapeString(fp),
		)), nil
}

func setHostNote(fields []string, cfg *config.Config) (string, error) {
	if len(fields) < 1 {
		return "", errors.New("usage: host note <name> [note]")
	}
	name := fields[0]
	target, err := cfg.SetHostNote(name, strings.Join(fields[1:], " "))
	if err != nil {
		return "", err
	}
	if target.Note == "" {
		return successText("host note cleared\n" + hostNameText(name)), nil
	}
	return successText("host note\n" + hostNameText(name) + "\n" + html.EscapeString(target.Note)), nil
}

func setHostField(fields []string, cfg *config.Config) (string, error) {
	if len(fields) < 2 || len(fields) > 3 {
		return "", errors.New("usage: host set <name> remote_work_dir [path]")
	}
	name := fields[0]
	field := fields[1]
	value := ""
	if len(fields) == 3 {
		value = fields[2]
	}
	switch field {
	case "remote_work_dir":
		target, err := cfg.SetHostRemoteWorkDir(name, value)
		if err != nil {
			return "", err
		}
		if target.RemoteWorkDir == "" {
			return successText("host remote_work_dir cleared\n" + hostNameText(name)), nil
		}
		return successText("host remote_work_dir\n" + hostNameText(name) + "\n" + html.EscapeString(target.RemoteWorkDir)), nil
	default:
		return "", errors.New("usage: host set <name> remote_work_dir [path]")
	}
}

func removeHost(fields []string, cfg *config.Config) (string, error) {
	if len(fields) != 1 {
		return "", errors.New("usage: host remove <name>")
	}
	name := fields[0]
	if err := cfg.RemoveTarget(name); err != nil {
		return "", err
	}
	return successText("host removed\n" + hostNameText(name)), nil
}

func hostNameText(name string) string {
	return "<b>" + html.EscapeString(name) + "</b>"
}

func parseGroupSelector(value string) (string, error) {
	group := strings.TrimPrefix(value, "@")
	if group == value {
		return "", errors.New("group must start with @")
	}
	if !config.ValidName(group) {
		return "", fmt.Errorf("bad group name %q", group)
	}
	return group, nil
}

func parseTargetAddress(value string) (string, string, int, error) {
	at := strings.LastIndex(value, "@")
	if at <= 0 || at == len(value)-1 {
		return "", "", 0, errors.New("target must be user@host:port")
	}
	user := value[:at]
	hostPort := value[at+1:]
	host, portText, err := net.SplitHostPort(hostPort)
	if err != nil {
		host = hostPort
		portText = "22"
		if i := strings.LastIndex(hostPort, ":"); i > 0 && strings.Count(hostPort, ":") == 1 {
			host = hostPort[:i]
			portText = hostPort[i+1:]
		}
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port <= 0 || port > 65535 {
		return "", "", 0, errors.New("bad port")
	}
	if user == "" || host == "" {
		return "", "", 0, errors.New("target must be user@host:port")
	}
	return user, host, port, nil
}

func publicKeyFingerprint(publicKey string) (string, error) {
	parts := strings.Fields(publicKey)
	if len(parts) < 2 {
		return "", errors.New("bad public key")
	}
	raw, err := base64.StdEncoding.DecodeString(parts[1])
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return "SHA256:" + strings.TrimRight(base64.StdEncoding.EncodeToString(sum[:]), "="), nil
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'"
}

// handleRun returns combined remote output, command, target, and exit code.
// err is non-nil only for transport-level failures (target unknown, key
// locked, ssh couldn't run). A remote non-zero exit is not an error — it's
// just the remote command's own signal, surfaced via exitCode.
func handleRun(ctx context.Context, cfg *config.Config, st *agent.State, fields []string) (output, command, target string, exitCode int, sshFailed bool, err error) {
	if len(fields) < 3 {
		return "", "", "", 0, false, errors.New("usage: /run <target> <command>")
	}
	target = fields[1]
	command = strings.Join(fields[2:], " ")
	output, exitCode, sshFailed, err = runTargetSelector(ctx, cfg, st, target, command)
	return output, command, target, exitCode, sshFailed, err
}

func handleGet(ctx context.Context, cfg *config.Config, st *agent.State, fields []string) error {
	if len(fields) < 3 || len(fields) > 4 {
		return errors.New("usage: get <target> <remote-file> [local-file]")
	}
	localName := defaultTransferName(fields[2])
	if len(fields) == 4 {
		localName = fields[3]
	}
	return copyFromTargetSelector(ctx, cfg, st, fields[1], fields[2], localName)
}

func handlePut(ctx context.Context, cfg *config.Config, st *agent.State, fields []string) error {
	if len(fields) < 3 || len(fields) > 4 {
		return errors.New("usage: put <target> <local-file> [remote-file]")
	}
	remoteName := defaultTransferName(fields[2])
	if len(fields) == 4 {
		remoteName = fields[3]
	}
	return copyToTargetSelector(ctx, cfg, st, fields[1], fields[2], remoteName)
}

func defaultTransferName(name string) string {
	clean := path.Clean(strings.ReplaceAll(name, "\\", "/"))
	return path.Base(clean)
}

func runTarget(ctx context.Context, cfg *config.Config, st *agent.State, name, command string) (output string, exitCode int, err error) {
	t, err := targetForSSH(cfg, st, name)
	if err != nil {
		return "", 0, err
	}
	return runSSH(ctx, cfg, st, name, t, command)
}

func runTargetSelector(ctx context.Context, cfg *config.Config, st *agent.State, selector, command string) (output string, exitCode int, sshFailed bool, err error) {
	return runTargetSelectorWithRunner(ctx, cfg, selector, command, st.AnyUnlocked, func(ctx context.Context, host, command string) (string, int, error) {
		return runTarget(ctx, cfg, st, host, command)
	})
}

type runTargetResult struct {
	output   string
	exitCode int
	err      error
}

func runTargetSelectorWithRunner(ctx context.Context, cfg *config.Config, selector, command string, isUnlocked func() bool, runner func(context.Context, string, string) (string, int, error)) (output string, exitCode int, sshFailed bool, err error) {
	if !isTargetExpr(selector) {
		output, exitCode, err = runner(ctx, selector, command)
		return output, exitCode, exitCode == 255, err
	}
	hosts, err := hostsForTargetExpr(cfg, selector)
	if err != nil {
		return "", 0, false, err
	}
	if len(hosts) == 0 {
		return "", 0, false, fmt.Errorf("target expression %q is empty", selector)
	}
	if !isUnlocked() {
		return "", 0, false, errors.New("key is locked")
	}
	results := make([]runTargetResult, len(hosts))
	sem := make(chan struct{}, maxParallelGroupRuns)
	var wg sync.WaitGroup
	for i, host := range hosts {
		sem <- struct{}{}
		wg.Add(1)
		go func(i int, host string) {
			defer wg.Done()
			defer func() { <-sem }()
			hostOutput, code, runErr := runner(ctx, host, command)
			results[i] = runTargetResult{output: hostOutput, exitCode: code, err: runErr}
		}(i, host)
	}
	wg.Wait()

	var b strings.Builder
	finalCode := 0
	for i, host := range hosts {
		if i > 0 {
			b.WriteString("\n\n")
		}
		b.WriteString("== ")
		b.WriteString(host)
		b.WriteString(" ==\n")
		hostOutput, code, runErr := results[i].output, results[i].exitCode, results[i].err
		if hostOutput != "" {
			b.WriteString(hostOutput)
			b.WriteString("\n")
		}
		if runErr != nil {
			b.WriteString(runErr.Error())
			sshFailed = true
			if finalCode == 0 {
				finalCode = 255
			}
			continue
		}
		if code == 255 {
			sshFailed = true
		}
		if code != 0 {
			b.WriteString("exit status ")
			b.WriteString(strconv.Itoa(code))
			if finalCode == 0 {
				finalCode = code
			}
		} else if hostOutput == "" {
			b.WriteString("ok")
		}
	}
	return strings.TrimRight(b.String(), "\n"), finalCode, sshFailed, nil
}

func targetForSSH(cfg *config.Config, st *agent.State, name string) (config.Target, error) {
	t, ok := cfg.Target(name)
	if !ok {
		return config.Target{}, fmt.Errorf("unknown target %q", name)
	}
	if t.Disabled {
		return config.Target{}, fmt.Errorf("target %q is disabled", name)
	}
	if !st.IsUnlockedFor(name) {
		return config.Target{}, errors.New("key is locked")
	}
	return t, nil
}

func copyFromTarget(ctx context.Context, cfg *config.Config, st *agent.State, targetName, remoteName, localName string) error {
	t, err := targetForSSH(cfg, st, targetName)
	if err != nil {
		return err
	}
	localPath, err := localWorkPath(cfg, localName)
	if err != nil {
		return err
	}
	remotePath, err := remoteWorkPath(cfg, t, remoteName)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(localPath), 0o700); err != nil {
		return err
	}
	return getSFTP(ctx, cfg, st, targetName, t, remotePath, localPath)
}

func copyFromTargetSelector(ctx context.Context, cfg *config.Config, st *agent.State, selector, remoteName, localName string) error {
	if !isTargetExpr(selector) {
		return copyFromTarget(ctx, cfg, st, selector, remoteName, localName)
	}
	return errors.New("get on group is not supported")
}

func copyToTarget(ctx context.Context, cfg *config.Config, st *agent.State, targetName, localName, remoteName string) error {
	t, err := targetForSSH(cfg, st, targetName)
	if err != nil {
		return err
	}
	localPath, err := localWorkPath(cfg, localName)
	if err != nil {
		return err
	}
	if info, err := os.Stat(localPath); err != nil {
		return err
	} else if info.IsDir() {
		return errors.New("local file is directory")
	}
	remotePath, err := remoteWorkPath(cfg, t, remoteName)
	if err != nil {
		return err
	}
	return putSFTP(ctx, cfg, st, targetName, t, localPath, remotePath)
}

func copyToTargetSelector(ctx context.Context, cfg *config.Config, st *agent.State, selector, localName, remoteName string) error {
	if !isTargetExpr(selector) {
		return copyToTarget(ctx, cfg, st, selector, localName, remoteName)
	}
	hosts, err := hostsForTargetExpr(cfg, selector)
	if err != nil {
		return err
	}
	if len(hosts) == 0 {
		return fmt.Errorf("target expression %q is empty", selector)
	}
	if !st.AnyUnlocked() {
		return errors.New("key is locked")
	}
	localPath, err := localWorkPath(cfg, localName)
	if err != nil {
		return err
	}
	if info, err := os.Stat(localPath); err != nil {
		return err
	} else if info.IsDir() {
		return errors.New("local file is directory")
	}
	var errs []string
	for _, host := range hosts {
		if err := copyToTarget(ctx, cfg, st, host, localName, remoteName); err != nil {
			errs = append(errs, host+": "+err.Error())
		}
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

func hostsForGroupSelector(cfg *config.Config, selector string) ([]string, error) {
	group, err := parseGroupSelector(selector)
	if err != nil {
		return nil, err
	}
	hosts := groupHosts(cfg, group)
	if len(hosts) == 0 {
		return nil, fmt.Errorf("group %q is empty", selector)
	}
	return hosts, nil
}

func isTargetExpr(selector string) bool {
	return strings.HasPrefix(selector, "@") || strings.ContainsAny(selector, ",+^")
}

func hostsForTargetExpr(cfg *config.Config, expr string) ([]string, error) {
	if !strings.ContainsAny(expr, ",+^") {
		if strings.HasPrefix(expr, "@") {
			return hostsForGroupSelector(cfg, expr)
		}
		if _, ok := cfg.Target(expr); !ok {
			return nil, fmt.Errorf("unknown target %q", expr)
		}
		return []string{expr}, nil
	}

	union := map[string]bool{}
	for _, clause := range strings.Split(expr, ",") {
		hosts, err := evalTargetClause(cfg, clause)
		if err != nil {
			return nil, err
		}
		for host := range hosts {
			union[host] = true
		}
	}
	return orderHosts(cfg, union), nil
}

func evalTargetClause(cfg *config.Config, clause string) (map[string]bool, error) {
	if clause == "" {
		return nil, fmt.Errorf("bad target expression")
	}
	parts, ops, err := splitTargetClause(clause)
	if err != nil {
		return nil, err
	}
	current, err := targetSet(cfg, parts[0])
	if err != nil {
		return nil, err
	}
	for i, op := range ops {
		next, err := targetSet(cfg, parts[i+1])
		if err != nil {
			return nil, err
		}
		switch op {
		case '+':
			for host := range current {
				if !next[host] {
					delete(current, host)
				}
			}
		case '^':
			for host := range next {
				delete(current, host)
			}
		}
	}
	return current, nil
}

func splitTargetClause(clause string) ([]string, []byte, error) {
	var parts []string
	var ops []byte
	start := 0
	for i := 0; i < len(clause); i++ {
		switch clause[i] {
		case '+', '^':
			if i == start {
				return nil, nil, fmt.Errorf("bad target expression")
			}
			parts = append(parts, clause[start:i])
			ops = append(ops, clause[i])
			start = i + 1
		}
	}
	if start == len(clause) {
		return nil, nil, fmt.Errorf("bad target expression")
	}
	parts = append(parts, clause[start:])
	return parts, ops, nil
}

func targetSet(cfg *config.Config, selector string) (map[string]bool, error) {
	if selector == "" {
		return nil, fmt.Errorf("bad target expression")
	}
	var hosts []string
	if strings.HasPrefix(selector, "@") {
		resolved, err := hostsForGroupSelector(cfg, selector)
		if err != nil {
			return nil, err
		}
		hosts = resolved
	} else {
		if _, ok := cfg.Target(selector); !ok {
			return nil, fmt.Errorf("unknown target %q", selector)
		}
		hosts = []string{selector}
	}
	out := make(map[string]bool, len(hosts))
	for _, host := range hosts {
		out[host] = true
	}
	return out, nil
}

func orderHosts(cfg *config.Config, set map[string]bool) []string {
	targets := cfg.AllTargets()
	names := make([]string, 0, len(targets))
	for name := range targets {
		if set[name] {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names
}

func localWorkPath(cfg *config.Config, name string) (string, error) {
	if badWorkName(name) || filepath.IsAbs(name) {
		return "", errors.New("bad local file")
	}
	base, err := filepath.Abs(cfg.WorkDir)
	if err != nil {
		return "", err
	}
	full := filepath.Join(base, filepath.Clean(name))
	rel, err := filepath.Rel(base, full)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", errors.New("bad local file")
	}
	return full, nil
}

func remoteWorkPath(cfg *config.Config, target config.Target, name string) (string, error) {
	if badWorkName(name) || strings.HasPrefix(name, "/") {
		return "", errors.New("bad remote file")
	}
	base := cfg.RemoteWorkDir
	if target.RemoteWorkDir != "" {
		base = target.RemoteWorkDir
	}
	if base == "" {
		base = "~/picoman"
	}
	if strings.ContainsAny(base, "\r\n") {
		return "", errors.New("bad remote work dir")
	}
	if strings.ContainsAny(base, " \t") {
		return "", errors.New("remote work dir with spaces is unsupported")
	}
	return path.Join(base, path.Clean(name)), nil
}

func badWorkName(name string) bool {
	if strings.TrimSpace(name) == "" {
		return true
	}
	clean := path.Clean(strings.ReplaceAll(name, "\\", "/"))
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || strings.Contains(clean, "/../") {
		return true
	}
	return strings.ContainsAny(name, " \t*?[]{}\r\n")
}

func targetPort(t config.Target) int {
	if t.Port == 0 {
		return 22
	}
	return t.Port
}

func successText(s string) string { return "✅ " + s }
func errorText(s string) string   { return "❌ " + s }
func warningText(s string) string { return "⚠️ " + s }
func infoText(s string) string    { return "ℹ️ " + s }
func unsealText() string          { return "🟡 unsealed" }

// Per-field byte budgets for HTML-escaped content. Sum stays well below
// Telegram's 4096 limit (≈ 600 + 3000 + wrapper tags + headers).
const (
	maxCommandBytes = 600
	maxOutputBytes  = 3000
	maxPathBytes    = 400
)

func runText(target, command, output string) string {
	return actionText("▶️ run", target) + "\n" + codeQuote(command, maxCommandBytes) + "\n" + outputText(output)
}

func runStartText(target, command string) string {
	return "⏳ " + actionText("▶️ run", target) + "\n" + codeQuote(command, maxCommandBytes)
}

func runErrorText(target, command, output, reason string) string {
	return "❌ " + actionText("▶️ run", target) + reasonText(reason) + "\n" + codeQuote(command, maxCommandBytes) + "\n" + outputText(output)
}

// chatRunText omits target and command: the reply quotes the request.
func chatRunText(output, reason string) string {
	if reason == "" {
		return outputText(output)
	}
	text := errorText(html.EscapeString(reason))
	if output != "" {
		text += "\n" + codeQuote(output, maxOutputBytes)
	}
	return text
}

func runStartAuditText(a *auditState, target, command string) string {
	if !auditFull(a) {
		return actionStartText("▶️ run", target)
	}
	return runStartText(target, command)
}

func runAuditText(a *auditState, target, command, output, reason string) string {
	if !auditFull(a) {
		if reason != "" {
			return "❌ " + actionText("▶️ run", target)
		}
		return actionText("▶️ run", target)
	}
	if reason != "" {
		return runErrorText(target, command, output, reason)
	}
	return runText(target, command, output)
}

func outputText(output string) string {
	if output == "" {
		return "(no output)"
	}
	return codeQuote(output, maxOutputBytes)
}

func codeQuote(s string, budget int) string {
	return "<blockquote>" + inlineCode(s, budget) + "</blockquote>"
}

func inlineCode(s string, budget int) string {
	return "<code>" + escapedCodeBlock(s, budget) + "</code>"
}

func reasonText(reason string) string {
	return " (" + html.EscapeString(reason) + ")"
}

func actionText(action, target string) string {
	return html.EscapeString(action) + " <b>" + html.EscapeString(target) + "</b>"
}

func actionStartText(action, target string) string {
	return "⏳ " + actionText(action, target)
}

func transferText(op, target, source, destination string) string {
	text := actionText(op, target) + " " + inlineCode(source, maxPathBytes)
	if destination != source {
		text += " → " + inlineCode(destination, maxPathBytes)
	}
	return text
}

func transferStartText(op, target, source, destination string) string {
	return "⏳ " + transferText(op, target, source, destination)
}

func transferErrorText(op, target, source, destination, reason string) string {
	return "❌ " + transferText(op, target, source, destination) + reasonText(reason)
}

func transferStartAuditText(a *auditState, op, target, source, destination string) string {
	if !auditFull(a) {
		return actionStartText(op, target)
	}
	return transferStartText(op, target, source, destination)
}

func transferAuditText(a *auditState, op, target, source, destination, reason string) string {
	if !auditFull(a) {
		if reason != "" {
			return "❌ " + actionText(op, target)
		}
		return actionText(op, target)
	}
	if reason != "" {
		return transferErrorText(op, target, source, destination, reason)
	}
	return transferText(op, target, source, destination)
}

func auditFull(a *auditState) bool {
	return a != nil && a.LogLevel() == "all"
}
