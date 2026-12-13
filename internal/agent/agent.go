package agent

import (
	"fmt"
	"io"
	"os"
	"sort"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// State is the sole owner of decrypted SSH credential material. It never
// exports a socket or starts an external signer process.
type State struct {
	keyPath    string
	maxTTL     time.Duration
	maxHostTTL time.Duration

	mu         sync.RWMutex
	until      time.Time
	hosts      map[string]time.Time
	passphrase string
	signer     ssh.Signer
	generation uint64
}

func New(keyPath string, maxTTL, maxHostTTL time.Duration) *State {
	return &State{keyPath: keyPath, maxTTL: maxTTL, maxHostTTL: maxHostTTL}
}

func (s *State) Unseal(passphrase string) error {
	if _, err := s.parseSigner(passphrase); err != nil {
		return err
	}
	s.mu.Lock()
	s.passphrase = passphrase
	s.mu.Unlock()
	return nil
}

func (s *State) parseSigner(passphrase string) (ssh.Signer, error) {
	if s.keyPath == "" {
		return nil, fmt.Errorf("key_path is empty")
	}
	key, err := os.ReadFile(s.keyPath)
	if err != nil {
		return nil, fmt.Errorf("read key: %w", err)
	}
	signer, err := ssh.ParsePrivateKeyWithPassphrase(key, []byte(passphrase))
	if err != nil {
		return nil, fmt.Errorf("bad passphrase")
	}
	return signer, nil
}

func (s *State) Seal() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lock()
	s.passphrase = ""
}

func (s *State) Sealed() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.passphrase == ""
}

// Unlock authorizes every target for ttl.
func (s *State) Unlock(ttl time.Duration) error {
	return s.unlock(ttl, s.maxTTL, func(until time.Time) { s.until = until })
}

// UnlockHosts authorizes only the named targets for ttl, independently of the
// global unlock.
func (s *State) UnlockHosts(hosts []string, ttl time.Duration) error {
	return s.unlock(ttl, s.maxHostTTL, func(until time.Time) {
		if s.hosts == nil {
			s.hosts = map[string]time.Time{}
		}
		for _, host := range hosts {
			s.hosts[host] = until
		}
	})
}

func (s *State) unlock(ttl, max time.Duration, grant func(time.Time)) error {
	if ttl <= 0 {
		return fmt.Errorf("ttl must be positive")
	}
	if ttl > max {
		return fmt.Errorf("ttl exceeds max %s", max)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	passphrase := s.passphrase
	if passphrase == "" {
		return fmt.Errorf("sealed")
	}
	if s.signer == nil {
		signer, err := s.parseSigner(passphrase)
		if err != nil {
			return err
		}
		s.signer = signer
		s.generation++
	}
	grant(time.Now().Add(ttl))
	return nil
}

func (s *State) Lock() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lock()
}

// LockHost revokes the target's own authorization; the global unlock stays.
func (s *State) LockHost(host string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.hosts[host]; !ok {
		return false
	}
	delete(s.hosts, host)
	s.dropIdleSigner(time.Now())
	return true
}

// LockExpired removes expired authorizations and reports whether the global
// one expired and which targets lost their own.
func (s *State) LockExpired(now time.Time) (global bool, hosts []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.until.IsZero() && !now.Before(s.until) {
		s.until = time.Time{}
		global = true
	}
	for host, until := range s.hosts {
		if !now.Before(until) {
			delete(s.hosts, host)
			hosts = append(hosts, host)
		}
	}
	sort.Strings(hosts)
	s.dropIdleSigner(now)
	return global, hosts
}

// dropIdleSigner forgets the key once nothing is authorized; expired entries
// stay for LockExpired to report.
func (s *State) dropIdleSigner(now time.Time) {
	if s.signer != nil && !s.activeLocked(now) {
		s.signer = nil
		s.generation++
	}
}

func (s *State) lock() {
	s.signer = nil
	s.until = time.Time{}
	s.hosts = nil
	s.generation++
}

func (s *State) activeLocked(now time.Time) bool {
	if s.signer == nil {
		return false
	}
	if now.Before(s.until) {
		return true
	}
	for _, until := range s.hosts {
		if now.Before(until) {
			return true
		}
	}
	return false
}

// IsUnlocked reports the global unlock.
func (s *State) IsUnlocked() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.signer != nil && time.Now().Before(s.until)
}

// IsUnlockedFor reports whether host may be reached now.
func (s *State) IsUnlockedFor(host string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.allowedLocked(host, time.Now())
}

func (s *State) allowedLocked(host string, now time.Time) bool {
	return s.signer != nil && (now.Before(s.until) || now.Before(s.hosts[host]))
}

// AnyUnlocked reports whether some target may be reached now.
func (s *State) AnyUnlocked() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.activeLocked(time.Now())
}

// HostUntil returns the targets' own authorizations.
func (s *State) HostUntil() map[string]time.Time {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make(map[string]time.Time, len(s.hosts))
	for host, until := range s.hosts {
		out[host] = until
	}
	return out
}

func (s *State) Until() time.Time {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.until
}

// Signer returns a signer that works only while host stays authorized.
func (s *State) Signer(host string) (ssh.Signer, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if !s.allowedLocked(host, time.Now()) {
		return nil, fmt.Errorf("key is locked")
	}
	return &guardedSigner{state: s, host: host, generation: s.generation, publicKey: s.signer.PublicKey()}, nil
}

type guardedSigner struct {
	state      *State
	host       string
	generation uint64
	publicKey  ssh.PublicKey
}

func (s *guardedSigner) PublicKey() ssh.PublicKey { return s.publicKey }

func (s *guardedSigner) Sign(random io.Reader, data []byte) (*ssh.Signature, error) {
	s.state.mu.RLock()
	defer s.state.mu.RUnlock()
	signer, err := s.currentSigner()
	if err != nil {
		return nil, err
	}
	return signer.Sign(random, data)
}

func (s *guardedSigner) SignWithAlgorithm(random io.Reader, data []byte, algorithm string) (*ssh.Signature, error) {
	s.state.mu.RLock()
	defer s.state.mu.RUnlock()
	signer, err := s.currentSigner()
	if err != nil {
		return nil, err
	}
	algorithmSigner, ok := signer.(ssh.AlgorithmSigner)
	if !ok {
		return nil, fmt.Errorf("signer does not support algorithm selection")
	}
	return algorithmSigner.SignWithAlgorithm(random, data, algorithm)
}

func (s *guardedSigner) currentSigner() (ssh.Signer, error) {
	if s.state.generation != s.generation || !s.state.allowedLocked(s.host, time.Now()) {
		return nil, fmt.Errorf("key is locked")
	}
	return s.state.signer, nil
}

var _ ssh.AlgorithmSigner = (*guardedSigner)(nil)
