package ops

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

// runnerState keeps runner refresh journals under the agent's state directory: one file per
// environment while a transaction is open, moved to history once it is settled.
type runnerState struct {
	dir  string
	mu   sync.Mutex
	held map[string]bool
}

func newRunnerState(stateDir string) *runnerState {
	return &runnerState{dir: filepath.Join(stateDir, "runner-transactions"), held: map[string]bool{}}
}

func (s *runnerState) path(container string) string {
	return filepath.Join(s.dir, container+".json")
}

// lock takes the environment's lifecycle lock: in this process and, through flock, against any
// other agent process, so two refreshes or a refresh and a recovery never overlap.
func (s *runnerState) lock(container string) (func(), error) {
	if !containerName.MatchString(container) {
		return nil, fmt.Errorf("%q is not a container name", container)
	}
	s.mu.Lock()
	if s.held[container] {
		s.mu.Unlock()
		return nil, fmt.Errorf("another lifecycle operation on %s is running", container)
	}
	s.held[container] = true
	s.mu.Unlock()
	release := func() {
		s.mu.Lock()
		delete(s.held, container)
		s.mu.Unlock()
	}
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		release()
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(s.dir, container+".lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		release()
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		release()
		return nil, fmt.Errorf("another lifecycle operation on %s is running", container)
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		f.Close()
		release()
	}, nil
}

func (s *runnerState) load(container string) (*runnerTxn, error) {
	raw, err := os.ReadFile(s.path(container))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var t runnerTxn
	if err := json.Unmarshal(raw, &t); err != nil {
		return nil, fmt.Errorf("runner refresh journal for %s is unreadable: %w", container, err)
	}
	return &t, nil
}

// save writes the journal atomically and durably: a temp file, fsync, rename, fsync the folder.
func (s *runnerState) save(t *runnerTxn) error {
	t.UpdatedAt = time.Now().UTC()
	return writeDurable(s.dir, s.path(t.Container), t)
}

// archive moves a settled transaction to history, kept as evidence for operators.
func (s *runnerState) archive(t *runnerTxn) error {
	t.UpdatedAt = time.Now().UTC()
	hist := filepath.Join(s.dir, "history")
	if err := writeDurable(hist, filepath.Join(hist, t.Container+"-"+t.ID+".json"), t); err != nil {
		return err
	}
	if err := os.Remove(s.path(t.Container)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return syncDir(s.dir)
}

func (s *runnerState) list() ([]*runnerTxn, error) {
	entries, err := os.ReadDir(s.dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var txns []*runnerTxn
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".json") {
			continue
		}
		t, err := s.load(strings.TrimSuffix(name, ".json"))
		if err != nil {
			return nil, err
		}
		if t != nil {
			txns = append(txns, t)
		}
	}
	sort.Slice(txns, func(i, j int) bool { return txns[i].Container < txns[j].Container })
	return txns, nil
}

// guard refuses lifecycle operations on an environment whose runner refresh is unresolved.
func (s *runnerState) guard(containers ...string) error {
	if s == nil {
		return nil
	}
	for _, c := range containers {
		t, err := s.load(c)
		if err != nil {
			return err
		}
		if t != nil && t.unresolved() {
			return fmt.Errorf("a runner refresh of %s (%s) is unresolved at stage %s; it must be recovered first", c, t.ID, t.Stage)
		}
	}
	return nil
}

// current reports an open transaction for environment.health, or nil.
func (s *runnerState) current(container string) map[string]any {
	if s == nil {
		return nil
	}
	t, err := s.load(container)
	if err != nil {
		return map[string]any{"error": err.Error(), "unresolved": true}
	}
	if t == nil {
		return nil
	}
	return map[string]any{"id": t.ID, "stage": t.Stage, "unresolved": t.unresolved(), "error": t.Error, "cleanup_error": t.CleanupError, "original_image_id": t.Original.ImageID, "target_image_id": t.TargetImageID}
}

func writeDurable(dir, path string, v any) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".journal-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(raw); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(f.Name(), path); err != nil {
		return err
	}
	return syncDir(dir)
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	return d.Sync()
}
