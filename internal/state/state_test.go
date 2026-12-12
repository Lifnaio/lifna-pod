package state

import (
	"os"
	"path/filepath"
	"testing"
)

func TestKeyIsCreatedOnceWithTightPermissions(t *testing.T) {
	s := Store{Dir: t.TempDir()}
	a, err := s.LoadOrCreateKey()
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.LoadOrCreateKey()
	if err != nil {
		t.Fatal(err)
	}
	if !a.Equal(b) {
		t.Fatal("key changed between loads")
	}
	info, err := os.Stat(filepath.Join(s.Dir, keyFile))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("key mode %v", info.Mode().Perm())
	}
}

func TestStateRoundTripAndDisconnect(t *testing.T) {
	s := Store{Dir: t.TempDir()}
	if _, err := s.Load(); err == nil {
		t.Fatal("expected not-enrolled error")
	}
	want := State{CoreURL: "https://core.example", ServerID: 7, ServerSlug: "pod-1", ProtocolVersion: "1.0", HeartbeatIntervalSeconds: 30}
	if err := s.Save(want); err != nil {
		t.Fatal(err)
	}
	got, err := s.Load()
	if err != nil || got != want {
		t.Fatalf("got %+v err %v", got, err)
	}
	if s.Disconnected() {
		t.Fatal("should start connected")
	}
	_ = s.SetDisconnected(true)
	if !s.Disconnected() {
		t.Fatal("should be disconnected")
	}
	_ = s.SetDisconnected(false)
	if s.Disconnected() {
		t.Fatal("should be reconnected")
	}
}
