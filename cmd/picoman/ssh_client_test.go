package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/pem"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"

	"picoman/internal/agent"
	"picoman/internal/config"
)

func TestDialSSHHandshakeTimeout(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		conn, err := listener.Accept()
		if err == nil {
			accepted <- conn
		}
	}()

	state, publicKey := unlockedTestState(t)
	port := listener.Addr().(*net.TCPAddr).Port
	cfg := &config.Config{SSHConnectTimeout: "50ms"}
	target := config.Target{User: "user", Host: "127.0.0.1", Port: port, PublicKey: publicKey}
	started := time.Now()
	if _, _, err := dialSSH(context.Background(), cfg, state, "test", target); err == nil {
		t.Fatal("dialSSH succeeded against a server that never spoke SSH")
	}
	if elapsed := time.Since(started); elapsed > 500*time.Millisecond {
		t.Fatalf("SSH handshake exceeded timeout: %s", elapsed)
	}
	select {
	case conn := <-accepted:
		conn.Close()
	case <-time.After(time.Second):
		t.Fatal("test server did not accept connection")
	}
}

func TestDialSSHHandshakeCancellation(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		conn, err := listener.Accept()
		if err == nil {
			accepted <- conn
		}
	}()

	state, publicKey := unlockedTestState(t)
	port := listener.Addr().(*net.TCPAddr).Port
	cfg := &config.Config{SSHConnectTimeout: "30s"}
	target := config.Target{User: "user", Host: "127.0.0.1", Port: port, PublicKey: publicKey}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, _, err := dialSSH(ctx, cfg, state, "test", target)
		done <- err
	}()
	select {
	case conn := <-accepted:
		defer conn.Close()
	case <-time.After(time.Second):
		t.Fatal("test server did not accept connection")
	}
	started := time.Now()
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("dialSSH succeeded after cancellation")
		}
		if elapsed := time.Since(started); elapsed > 500*time.Millisecond {
			t.Fatalf("handshake cancellation took %s", elapsed)
		}
	case <-time.After(time.Second):
		t.Fatal("handshake did not stop after cancellation")
	}
}

func TestPinnedHostKeyIsRequired(t *testing.T) {
	if _, err := parsePinnedHostKey(""); err == nil {
		t.Fatal("empty host key accepted")
	}
	if _, err := parsePinnedHostKey("not a key"); err == nil {
		t.Fatal("invalid host key accepted")
	}
	_, publicKey := unlockedTestState(t)
	if _, err := parsePinnedHostKey(publicKey); err != nil {
		t.Fatalf("valid host key rejected: %v", err)
	}
}

func TestPinnedRSAHostKeyUsesSHA2Algorithms(t *testing.T) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(privateKey)
	if err != nil {
		t.Fatal(err)
	}
	got := pinnedHostKeyAlgorithms(signer.PublicKey())
	want := []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSA}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("RSA host-key algorithms = %v, want %v", got, want)
	}
}

func TestLockedBufferAcceptsConcurrentStreams(t *testing.T) {
	var buffer lockedBuffer
	done := make(chan struct{}, 2)
	for _, value := range []string{"stdout", "stderr"} {
		go func() {
			for range 100 {
				_, _ = buffer.Write([]byte(value))
			}
			done <- struct{}{}
		}()
	}
	<-done
	<-done
	got := buffer.String()
	if strings.Count(got, "stdout") != 100 || strings.Count(got, "stderr") != 100 {
		t.Fatalf("concurrent output lost data: %d bytes", len(got))
	}
}

func TestSFTPPutAndGet(t *testing.T) {
	serverConn, clientConn := net.Pipe()
	handlers := sftp.InMemHandler()
	fileCmd := &recordingFileCmd{FileCmder: handlers.FileCmd}
	handlers.FileCmd = fileCmd
	server := sftp.NewRequestServer(serverConn, handlers)
	serverDone := make(chan error, 1)
	go func() { serverDone <- server.Serve() }()
	client, err := sftp.NewClientPipe(clientConn, clientConn)
	if err != nil {
		t.Fatal(err)
	}

	localDir := t.TempDir()
	source := filepath.Join(localDir, "source")
	destination := filepath.Join(localDir, "destination")
	want := []byte("picoman sftp round trip\n")
	if err := os.WriteFile(source, want, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := uploadSFTP(client, source, "/remote"); err != nil {
		t.Fatalf("uploadSFTP: %v", err)
	}
	if got, want := fileCmd.mode, os.FileMode(0o600); got != want {
		t.Fatalf("remote mode = %o, want %o", got, want)
	}
	want = []byte("atomic replacement\n")
	if err := os.WriteFile(source, want, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := uploadSFTP(client, source, "/remote"); err != nil {
		t.Fatalf("replacement uploadSFTP: %v", err)
	}
	if err := downloadSFTP(client, "/remote", destination); err != nil {
		t.Fatalf("downloadSFTP: %v", err)
	}
	got, err := os.ReadFile(destination)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Fatalf("download = %q, want %q", got, want)
	}

	client.Close()
	server.Close()
	clientConn.Close()
	serverConn.Close()
	if err := <-serverDone; err != nil && err != io.EOF {
		t.Fatalf("SFTP server: %v", err)
	}
}

type recordingFileCmd struct {
	sftp.FileCmder
	mode os.FileMode
}

func (h *recordingFileCmd) Filecmd(request *sftp.Request) error {
	if request.Method == "Setstat" && request.AttrFlags().Permissions {
		h.mode = request.Attributes().FileMode().Perm()
	}
	return h.FileCmder.Filecmd(request)
}

func (h *recordingFileCmd) PosixRename(request *sftp.Request) error {
	return h.FileCmder.(sftp.PosixRenameFileCmder).PosixRename(request)
}

func TestProductionCodeHasNoExternalSSHCapability(t *testing.T) {
	root := filepath.Clean(filepath.Join("..", ".."))
	forbidden := []string{
		"SSH_AUTH_SOCK",
		`CommandContext(ctx, "ssh"`, `Command("ssh"`,
		`CommandContext(ctx, "scp"`, `Command("scp"`,
		`CommandContext(ctx, "sftp"`, `Command("sftp"`,
		`CommandContext(ctx, "ssh-agent"`, `Command("ssh-agent"`,
		`CommandContext(ctx, "ssh-add"`, `Command("ssh-add"`,
	}
	err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, value := range forbidden {
			if strings.Contains(string(data), value) {
				t.Errorf("%s contains forbidden SSH capability %q", path, value)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func unlockedTestState(t *testing.T) (*agent.State, string) {
	t.Helper()
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKeyWithPassphrase(privateKey, "test", []byte("passphrase"))
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(t.TempDir(), "id_ed25519")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	state := agent.New(keyPath, time.Minute, time.Minute)
	if err := state.Unseal("passphrase"); err != nil {
		t.Fatal(err)
	}
	if err := state.Unlock(time.Minute); err != nil {
		t.Fatal(err)
	}
	key, err := ssh.NewPublicKey(publicKey)
	if err != nil {
		t.Fatal(err)
	}
	return state, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
}

func TestRunSSHThroughJumpChain(t *testing.T) {
	state, _ := unlockedTestState(t)
	cfg := &config.Config{SSHConnectTimeout: "5s", HostDB: filepath.Join(t.TempDir(), "hosts.json")}
	for _, name := range []string{"a", "b", "c"} {
		port, hostKey := startTestSSHServer(t, name)
		if err := cfg.UpsertTarget(name, config.Target{User: "user", Host: "127.0.0.1", Port: port, PublicKey: hostKey}); err != nil {
			t.Fatal(err)
		}
	}
	for name, jump := range map[string]string{"b": "a", "c": "b"} {
		if _, err := cfg.SetHostJump(name, jump); err != nil {
			t.Fatal(err)
		}
	}
	target, _ := cfg.Target("c")
	output, code, err := runSSH(context.Background(), cfg, state, "c", target, "hello")
	if err != nil || code != 0 || output != "c: hello" {
		t.Fatalf("runSSH through jumps = %q, %d, %v", output, code, err)
	}

	jump, _ := cfg.Target("b")
	_, wrongKey := startTestSSHServer(t, "wrong")
	jump.PublicKey = wrongKey
	if err := cfg.UpsertTarget("b", jump); err != nil {
		t.Fatal(err)
	}
	output, code, _ = runSSH(context.Background(), cfg, state, "c", target, "hello")
	if code != 255 || !strings.HasPrefix(output, "jump b: ssh handshake:") {
		t.Fatalf("unpinned jump host key = %q, %d", output, code)
	}
}

// startTestSSHServer answers exec with "<name>: <command>" and forwards direct-tcpip.
func startTestSSHServer(t *testing.T, name string) (int, string) {
	t.Helper()
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostSigner, err := ssh.NewSignerFromKey(privateKey)
	if err != nil {
		t.Fatal(err)
	}
	serverConfig := &ssh.ServerConfig{
		PublicKeyCallback: func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) { return nil, nil },
	}
	serverConfig.AddHostKey(hostSigner)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go serveTestSSH(conn, name, serverConfig)
		}
	}()
	hostKey := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(hostSigner.PublicKey())))
	return listener.Addr().(*net.TCPAddr).Port, hostKey
}

func serveTestSSH(conn net.Conn, name string, serverConfig *ssh.ServerConfig) {
	defer conn.Close()
	_, channels, requests, err := ssh.NewServerConn(conn, serverConfig)
	if err != nil {
		return
	}
	go ssh.DiscardRequests(requests)
	for newChannel := range channels {
		switch newChannel.ChannelType() {
		case "direct-tcpip":
			var forward struct {
				Host       string
				Port       uint32
				OriginHost string
				OriginPort uint32
			}
			if err := ssh.Unmarshal(newChannel.ExtraData(), &forward); err != nil {
				newChannel.Reject(ssh.ConnectionFailed, err.Error())
				continue
			}
			upstream, err := net.Dial("tcp", net.JoinHostPort(forward.Host, strconv.Itoa(int(forward.Port))))
			if err != nil {
				newChannel.Reject(ssh.ConnectionFailed, err.Error())
				continue
			}
			channel, channelRequests, err := newChannel.Accept()
			if err != nil {
				upstream.Close()
				continue
			}
			go ssh.DiscardRequests(channelRequests)
			go func() {
				_, _ = io.Copy(channel, upstream)
				channel.Close()
			}()
			go func() {
				_, _ = io.Copy(upstream, channel)
				upstream.Close()
			}()
		case "session":
			channel, channelRequests, err := newChannel.Accept()
			if err != nil {
				continue
			}
			go func() {
				defer channel.Close()
				for request := range channelRequests {
					if request.Type != "exec" {
						request.Reply(false, nil)
						continue
					}
					var exec struct{ Command string }
					_ = ssh.Unmarshal(request.Payload, &exec)
					request.Reply(true, nil)
					_, _ = io.WriteString(channel, name+": "+exec.Command)
					_, _ = channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
					return
				}
			}()
		default:
			newChannel.Reject(ssh.UnknownChannelType, "unsupported")
		}
	}
}
