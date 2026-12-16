package upgrade

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var newBinary = []byte("#!/bin/sh\necho 'lifna-pod 0.3.0 (protocol 1.0)'\n")

func sum(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func releaseServer(t *testing.T) *httptest.Server {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/download/v0.3.0/lifna-pod_linux_amd64" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = w.Write(newBinary)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestStageChecksTheSignedHashAndWaitsForCommit(t *testing.T) {
	srv := releaseServer(t)
	dir := t.TempDir()
	p := Params{Version: "v0.3.0", URL: srv.URL + "/download/v0.3.0", SHA256: map[string]string{"amd64": sum(newBinary)}}

	if _, err := Stage(context.Background(), srv.Client(), dir, "amd64", "0.2.1", p); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(Dir(dir), requestFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("request must not reach the updater before Commit")
	}
	if err := Commit(dir); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(filepath.Join(Dir(dir), requestFile))
	var req Request
	_ = json.Unmarshal(raw, &req)
	if req.Version != "v0.3.0" || req.From != "0.2.1" || req.SHA256 != sum(newBinary) {
		t.Fatalf("request %+v", req)
	}

	p.SHA256["amd64"] = strings.Repeat("0", 64)
	if _, err := Stage(context.Background(), srv.Client(), t.TempDir(), "amd64", "0.2.1", p); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("tampered binary accepted: %v", err)
	}
}

func TestParamsAreValidated(t *testing.T) {
	good := Params{Version: "v0.3.0", URL: "https://github.com/lifnaio/lifna-pod/releases/download/v0.3.0", SHA256: map[string]string{"amd64": sum(newBinary)}}
	if _, err := good.Validate("amd64"); err != nil {
		t.Fatal(err)
	}
	for name, p := range map[string]Params{
		"version":   {Version: "v0.3.0; rm -rf /", URL: good.URL, SHA256: good.SHA256},
		"http":      {Version: "v0.3.0", URL: "http://example.com/x", SHA256: good.SHA256},
		"query":     {Version: "v0.3.0", URL: good.URL + "?x=1", SHA256: good.SHA256},
		"no arch":   {Version: "v0.3.0", URL: good.URL, SHA256: map[string]string{"arm64": sum(newBinary)}},
		"bad hash":  {Version: "v0.3.0", URL: good.URL, SHA256: map[string]string{"amd64": "abc"}},
		"no prefix": {Version: "0.3.0", URL: good.URL, SHA256: good.SHA256},
	} {
		if _, err := p.Validate("amd64"); err == nil {
			t.Errorf("%s: accepted %+v", name, p)
		}
	}
}

type fakeHost struct {
	calls     []string
	healthy   bool
	stateDir  string
	failSetup bool
}

func (f *fakeHost) run(_ context.Context, name string, args ...string) ([]byte, error) {
	f.calls = append(f.calls, filepath.Base(name)+" "+strings.Join(args, " "))
	switch {
	case len(args) == 1 && args[0] == "version":
		raw, _ := os.ReadFile(name)
		if strings.Contains(string(raw), "0.3.0") {
			return []byte("lifna-pod 0.3.0 (protocol 1.0)\n"), nil
		}
		return []byte("lifna-pod 0.2.1 (protocol 1.0)\n"), nil
	case len(args) == 1 && args[0] == "install-host-config":
		raw, _ := os.ReadFile(name)
		if f.failSetup && strings.Contains(string(raw), "0.3.0") {
			return []byte("boom"), errors.New("exit 1")
		}
	case name == "systemctl" && f.healthy:
		_ = os.WriteFile(filepath.Join(Dir(f.stateDir), healthyFile), []byte("0.3.0\n"), 0o600)
	}
	return nil, nil
}

func setupApply(t *testing.T, healthy bool) (Applier, *fakeHost, string) {
	t.Helper()
	stateDir := t.TempDir()
	binDir := t.TempDir()
	bin := filepath.Join(binDir, "lifna-pod")
	_ = os.WriteFile(bin, []byte("old 0.2.1"), 0o755)
	_ = os.MkdirAll(Dir(stateDir), 0o700)
	_ = os.WriteFile(filepath.Join(Dir(stateDir), stagedBinary), newBinary, 0o600)
	raw, _ := json.Marshal(Request{Version: "v0.3.0", From: "0.2.1", SHA256: sum(newBinary)})
	_ = os.WriteFile(filepath.Join(Dir(stateDir), requestFile), raw, 0o600)

	host := &fakeHost{healthy: healthy, stateDir: stateDir}
	a := Applier{
		StateDir: stateDir, Binary: bin, Run: host.run,
		HealthTimeout: 50 * time.Millisecond, Poll: 5 * time.Millisecond,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: time.Now,
	}
	return a, host, bin
}

func TestApplyInstallsAndKeepsTheNewAgentWhenItChecksIn(t *testing.T) {
	a, host, bin := setupApply(t, true)
	res := a.Apply(context.Background())
	if res.Status != "succeeded" || res.Version != "v0.3.0" {
		t.Fatalf("status %+v", res)
	}
	if got, _ := os.ReadFile(bin); string(got) != string(newBinary) {
		t.Fatal("new binary not installed")
	}
	if got, _ := os.ReadFile(bin + ".previous"); string(got) != "old 0.2.1" {
		t.Fatal("previous binary not kept")
	}
	if _, err := os.Stat(filepath.Join(Dir(a.StateDir), requestFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("request left behind; the path unit would loop")
	}
	if !strings.Contains(strings.Join(host.calls, "|"), "systemctl restart lifna-pod.service") {
		t.Fatalf("agent not restarted: %v", host.calls)
	}
	if s := ReadStatus(a.StateDir); s == nil || s.Status != "succeeded" || s.From != "0.2.1" {
		t.Fatalf("status file %+v", s)
	}
}

func TestApplyRollsBackWhenTheNewAgentNeverChecksIn(t *testing.T) {
	a, _, bin := setupApply(t, false)
	res := a.Apply(context.Background())
	if res.Status != "rolled_back" || !strings.Contains(res.Error, "did not check in") {
		t.Fatalf("status %+v", res)
	}
	if got, _ := os.ReadFile(bin); string(got) != "old 0.2.1" {
		t.Fatalf("old binary not restored: %q", got)
	}
}

func TestApplyRollsBackWhenHostSetupFails(t *testing.T) {
	a, host, bin := setupApply(t, true)
	host.failSetup = true
	res := a.Apply(context.Background())
	if res.Status != "rolled_back" {
		t.Fatalf("status %+v", res)
	}
	if got, _ := os.ReadFile(bin); string(got) != "old 0.2.1" {
		t.Fatal("old binary not restored")
	}
}

func TestApplyRefusesABinaryThatChangedAfterStaging(t *testing.T) {
	a, host, bin := setupApply(t, true)
	_ = os.WriteFile(filepath.Join(Dir(a.StateDir), stagedBinary), []byte("evil"), 0o600)
	res := a.Apply(context.Background())
	if res.Status != "failed" || !strings.Contains(res.Error, "checksum") {
		t.Fatalf("status %+v", res)
	}
	if got, _ := os.ReadFile(bin); string(got) != "old 0.2.1" {
		t.Fatal("binary was replaced")
	}
	if len(host.calls) != 0 {
		t.Fatalf("ran %v", host.calls)
	}
}

func TestApplyWithNoRequestDoesNothing(t *testing.T) {
	a, _, _ := setupApply(t, true)
	_ = os.Remove(filepath.Join(Dir(a.StateDir), requestFile))
	if res := a.Apply(context.Background()); res.Status != "" {
		t.Fatalf("status %+v", res)
	}
}
