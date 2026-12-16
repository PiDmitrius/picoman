package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"

	"picoman/internal/agent"
	"picoman/internal/config"
)

func runSSH(ctx context.Context, cfg *config.Config, st *agent.State, name string, t config.Target, command string) (string, int, error) {
	client, closeClient, err := dialSSH(ctx, cfg, st, name, t)
	if err != nil {
		return err.Error(), 255, nil
	}
	defer closeClient()

	session, err := client.NewSession()
	if err != nil {
		return err.Error(), 255, nil
	}
	defer session.Close()

	var output lockedBuffer
	session.Stdout = &output
	session.Stderr = &output
	err = session.Run(command)
	text := strings.TrimRight(output.String(), "\n")
	if err == nil {
		return text, 0, nil
	}
	var exitErr *ssh.ExitError
	if errors.As(err, &exitErr) {
		return text, exitErr.ExitStatus(), nil
	}
	if text != "" {
		text += "\n"
	}
	return text + err.Error(), 255, nil
}

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

func getSFTP(ctx context.Context, cfg *config.Config, st *agent.State, name string, t config.Target, remotePath, localPath string) error {
	client, closeClient, err := dialSSH(ctx, cfg, st, name, t)
	if err != nil {
		return err
	}
	defer closeClient()
	sftpClient, err := sftp.NewClient(client)
	if err != nil {
		return fmt.Errorf("start sftp: %w", err)
	}
	defer sftpClient.Close()
	return downloadSFTP(sftpClient, remotePath, localPath)
}

func downloadSFTP(sftpClient *sftp.Client, remotePath, localPath string) error {
	remotePath, err := expandRemoteHome(sftpClient, remotePath)
	if err != nil {
		return err
	}
	remote, err := sftpClient.Open(remotePath)
	if err != nil {
		return fmt.Errorf("open remote file: %w", err)
	}
	defer remote.Close()

	tmp, err := os.CreateTemp(filepath.Dir(localPath), ".picoman-get-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	keep := false
	defer func() {
		tmp.Close()
		if !keep {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := io.Copy(tmp, remote); err != nil {
		return fmt.Errorf("download: %w", err)
	}
	if err := remote.Close(); err != nil {
		return fmt.Errorf("close remote file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, localPath); err != nil {
		return err
	}
	keep = true
	return nil
}

func putSFTP(ctx context.Context, cfg *config.Config, st *agent.State, name string, t config.Target, localPath, remotePath string) error {
	client, closeClient, err := dialSSH(ctx, cfg, st, name, t)
	if err != nil {
		return err
	}
	defer closeClient()
	sftpClient, err := sftp.NewClient(client)
	if err != nil {
		return fmt.Errorf("start sftp: %w", err)
	}
	defer sftpClient.Close()
	return uploadSFTP(sftpClient, localPath, remotePath)
}

func uploadSFTP(sftpClient *sftp.Client, localPath, remotePath string) error {
	local, err := os.Open(localPath)
	if err != nil {
		return err
	}
	defer local.Close()

	remotePath, err = expandRemoteHome(sftpClient, remotePath)
	if err != nil {
		return err
	}
	if _, ok := sftpClient.HasExtension("posix-rename@openssh.com"); !ok {
		return errors.New("server does not support atomic file replacement")
	}
	info, err := local.Stat()
	if err != nil {
		return err
	}
	tempPath, err := remoteTempPath(remotePath)
	if err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			_ = sftpClient.Remove(tempPath)
		}
	}()
	remote, err := sftpClient.OpenFile(tempPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL)
	if err != nil {
		return fmt.Errorf("open remote file: %w", err)
	}
	if err := remote.Chmod(info.Mode().Perm()); err != nil {
		remote.Close()
		return fmt.Errorf("set remote mode: %w", err)
	}
	if _, err := io.Copy(remote, local); err != nil {
		remote.Close()
		return fmt.Errorf("upload: %w", err)
	}
	if err := remote.Close(); err != nil {
		return fmt.Errorf("close remote file: %w", err)
	}
	err = sftpClient.PosixRename(tempPath, remotePath)
	if err != nil {
		return fmt.Errorf("commit remote file: %w", err)
	}
	committed = true
	return nil
}

func remoteTempPath(destination string) (string, error) {
	random := make([]byte, 16)
	if _, err := rand.Read(random); err != nil {
		return "", fmt.Errorf("random remote temp name: %w", err)
	}
	name := "." + path.Base(destination) + ".picoman-" + hex.EncodeToString(random)
	return path.Join(path.Dir(destination), name), nil
}

func dialSSH(ctx context.Context, cfg *config.Config, st *agent.State, name string, t config.Target) (*ssh.Client, func(), error) {
	var chain []string
	if t.Jump != "" {
		var err error
		if chain, err = cfg.JumpChain(name); err != nil {
			return nil, nil, err
		}
	}
	hops := make([]config.Target, len(chain))
	for i, hop := range chain {
		hopTarget, ok := cfg.Target(hop)
		if !ok {
			return nil, nil, fmt.Errorf("unknown jump target %q", hop)
		}
		if hopTarget.Disabled {
			return nil, nil, fmt.Errorf("jump target %q is disabled", hop)
		}
		hops[i] = hopTarget
	}
	chain = append(chain, name)
	hops = append(hops, t)
	signers := make([]ssh.Signer, len(chain))
	for i, hop := range chain {
		signer, err := st.Signer(hop)
		if err != nil {
			return nil, nil, hopError(hop, name, err)
		}
		signers[i] = signer
	}

	address := targetAddress(hops[0])
	connectTimeout := config.SSHConnectTimeout(cfg)
	handshakeDeadline := time.Now().Add(connectTimeout)
	dialer := net.Dialer{Timeout: connectTimeout}
	netConn, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, nil, hopError(chain[0], name, fmt.Errorf("connect %s: %w", address, err))
	}
	// Every hop runs inside netConn, so its deadline and closing it bound the whole chain.
	stopHandshakeCancel := context.AfterFunc(ctx, func() { _ = netConn.Close() })
	defer stopHandshakeCancel()
	var clients []*ssh.Client
	closeAll := func() {
		// The socket goes first: closing a client may block on writing to it.
		_ = netConn.Close()
		for i := len(clients) - 1; i >= 0; i-- {
			_ = clients[i].Close()
		}
	}
	connected := false
	defer func() {
		if !connected {
			closeAll()
		}
	}()

	if deadline, ok := ctx.Deadline(); ok && deadline.Before(handshakeDeadline) {
		handshakeDeadline = deadline
	}
	if err := netConn.SetDeadline(handshakeDeadline); err != nil {
		return nil, nil, err
	}
	conn := netConn
	for i, hop := range hops {
		if i > 0 {
			address = targetAddress(hop)
			conn, err = clients[i-1].Dial("tcp", address)
			if err != nil {
				return nil, nil, hopError(chain[i], name, fmt.Errorf("connect %s: %w", address, err))
			}
		}
		client, err := sshHandshake(conn, address, signers[i], hop)
		if err != nil {
			conn.Close()
			return nil, nil, hopError(chain[i], name, err)
		}
		clients = append(clients, client)
	}
	if !stopHandshakeCancel() {
		return nil, nil, ctx.Err()
	}
	if deadline, ok := ctx.Deadline(); ok {
		if err := netConn.SetDeadline(deadline); err != nil {
			return nil, nil, err
		}
	} else if err := netConn.SetDeadline(time.Time{}); err != nil {
		return nil, nil, err
	}

	stopCancel := context.AfterFunc(ctx, closeAll)
	connected = true
	closeClient := func() {
		stopCancel()
		closeAll()
	}
	return clients[len(clients)-1], closeClient, nil
}

func sshHandshake(conn net.Conn, address string, signer ssh.Signer, t config.Target) (*ssh.Client, error) {
	hostKey, err := parsePinnedHostKey(t.PublicKey)
	if err != nil {
		return nil, err
	}
	clientConfig := &ssh.ClientConfig{
		User:              t.User,
		Auth:              []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback:   ssh.FixedHostKey(hostKey),
		HostKeyAlgorithms: pinnedHostKeyAlgorithms(hostKey),
	}
	c, channels, requests, err := ssh.NewClientConn(conn, address, clientConfig)
	if err != nil {
		return nil, fmt.Errorf("ssh handshake: %w", err)
	}
	return ssh.NewClient(c, channels, requests), nil
}

func targetAddress(t config.Target) string {
	return net.JoinHostPort(t.Host, strconv.Itoa(targetPort(t)))
}

func hopError(hop, name string, err error) error {
	if hop == name {
		return err
	}
	return fmt.Errorf("jump %s: %w", hop, err)
}

func pinnedHostKeyAlgorithms(key ssh.PublicKey) []string {
	if key.Type() == ssh.KeyAlgoRSA {
		return []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSA}
	}
	return []string{key.Type()}
}

func parsePinnedHostKey(value string) (ssh.PublicKey, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil, errors.New("target has no pinned host key")
	}
	key, _, _, rest, err := ssh.ParseAuthorizedKey([]byte(value))
	if err != nil || len(strings.TrimSpace(string(rest))) != 0 {
		return nil, errors.New("target has invalid pinned host key")
	}
	return key, nil
}

func expandRemoteHome(client *sftp.Client, remotePath string) (string, error) {
	if remotePath != "~" && !strings.HasPrefix(remotePath, "~/") {
		return remotePath, nil
	}
	home, err := client.Getwd()
	if err != nil {
		return "", fmt.Errorf("resolve remote home: %w", err)
	}
	if remotePath == "~" {
		return home, nil
	}
	return path.Join(home, strings.TrimPrefix(remotePath, "~/")), nil
}
