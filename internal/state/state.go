// Package state keeps the Pod's identity on disk: its private key and the Core it enrolled with.
package state

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

const (
	keyFile          = "pod.key"
	stateFile        = "state.json"
	disconnectedFile = "disconnected"
)

// State is what the agent remembers after enrolment.
type State struct {
	CoreURL                  string `json:"core_url"`
	ServerID                 int64  `json:"server_id"`
	ServerSlug               string `json:"server_slug"`
	ProtocolVersion          string `json:"protocol_version"`
	HeartbeatIntervalSeconds int    `json:"heartbeat_interval_seconds"`
	// JobSigningPublicKey is Core's key, pinned at enrolment. Jobs signed by anything else are refused.
	JobSigningPublicKey string `json:"job_signing_public_key"`
	JobSigningKeyID     string `json:"job_signing_key_id"`
}

// Store reads and writes files in one directory, /etc/lifna-pod by default.
type Store struct{ Dir string }

// DefaultDir is used unless LIFNA_POD_DIR is set.
func DefaultDir() string {
	if d := os.Getenv("LIFNA_POD_DIR"); d != "" {
		return d
	}
	return "/etc/lifna-pod"
}

func (s Store) path(name string) string { return filepath.Join(s.Dir, name) }

// LoadOrCreateKey returns the Pod's private key, generating it on first use. It never leaves this file.
func (s Store) LoadOrCreateKey() (ed25519.PrivateKey, error) {
	raw, err := os.ReadFile(s.path(keyFile))
	if err == nil {
		if len(raw) != ed25519.SeedSize {
			return nil, fmt.Errorf("%s is corrupt", s.path(keyFile))
		}
		return ed25519.NewKeyFromSeed(raw), nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return nil, err
	}
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return nil, err
	}
	if err := writeAtomic(s.path(keyFile), seed, 0o600); err != nil {
		return nil, err
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// ResetKey deletes the key so the next enrolment uses a fresh identity.
func (s Store) ResetKey() error {
	err := os.Remove(s.path(keyFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// Load returns the saved state, or an error if the Pod has not enrolled.
func (s Store) Load() (State, error) {
	var st State
	raw, err := os.ReadFile(s.path(stateFile))
	if errors.Is(err, os.ErrNotExist) {
		return st, errors.New("this Pod has not enrolled; run `lifna-pod enrol <core-url> <token>`")
	}
	if err != nil {
		return st, err
	}
	return st, json.Unmarshal(raw, &st)
}

// Save writes state atomically.
func (s Store) Save(st State) error {
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return err
	}
	return writeAtomic(s.path(stateFile), raw, 0o600)
}

// SetDisconnected records the operator's choice to stop talking to Core. Sites keep running.
func (s Store) SetDisconnected(on bool) error {
	if !on {
		err := os.Remove(s.path(disconnectedFile))
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	return writeAtomic(s.path(disconnectedFile), []byte("disconnected by operator\n"), 0o600)
}

// Disconnected reports whether the operator has cut this Pod off from Core.
func (s Store) Disconnected() bool {
	_, err := os.Stat(s.path(disconnectedFile))
	return err == nil
}

func writeAtomic(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
