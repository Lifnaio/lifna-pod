package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/lifnaio/lifna-pod/internal/ops"
	"github.com/lifnaio/lifna-pod/internal/upgrade"
)

func TestUpgradeJobStagesTheReleaseAndHandsItOverOnlyAfterReporting(t *testing.T) {
	binary := []byte("new agent")
	sum := sha256.Sum256(binary)
	release := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(binary)
	}))
	defer release.Close()

	core := newJobCore(t)
	a, st, srv := jobAgent(t, core, ops.Registry{})
	defer srv.Close()
	a.Ops[UpgradeCapability] = a.upgradeAgent()
	a.Downloads = release.Client()
	a.Arch = "amd64"
	core.queue(job("01UPGRADEAAAAAAAAAAAAAAAAA", "agent.upgrade", `{"version":"v9.9.9","url":"`+release.URL+`/download/v9.9.9","sha256":{"amd64":"`+hex.EncodeToString(sum[:])+`"}}`), nil)

	if _, err := a.PollOnce(context.Background(), st, core.signKey.Public().(ed25519.PublicKey)); err != nil {
		t.Fatal(err)
	}
	res := core.results["01UPGRADEAAAAAAAAAAAAAAAAA"]
	if res.Status != "succeeded" || res.Result["scheduled"] != true {
		t.Fatalf("result %+v", res)
	}
	if _, err := os.Stat(filepath.Join(upgrade.Dir(a.Store.Dir), "request.json")); err != nil {
		t.Fatal("upgrade was not handed to the updater")
	}
	if !a.jobsPaused() {
		t.Fatal("jobs keep running while the agent is about to restart")
	}
	if _, err := os.Stat(filepath.Join(a.Store.Dir, "busy")); err == nil {
		t.Fatal("busy marker left behind after the job")
	}
}

func TestUpgradeToTheRunningVersionIsANoOp(t *testing.T) {
	core := newJobCore(t)
	a, st, srv := jobAgent(t, core, ops.Registry{})
	defer srv.Close()
	a.Ops[UpgradeCapability] = a.upgradeAgent()
	a.Arch = "amd64"
	old := Version
	Version = "0.3.0"
	defer func() { Version = old }()
	core.queue(job("01UPGRADEBBBBBBBBBBBBBBBBB", "agent.upgrade", `{"version":"v0.3.0","url":"https://example.invalid/x","sha256":{"amd64":"`+hex.EncodeToString(make([]byte, 32))+`"}}`), nil)

	if _, err := a.PollOnce(context.Background(), st, core.signKey.Public().(ed25519.PublicKey)); err != nil {
		t.Fatal(err)
	}
	res := core.results["01UPGRADEBBBBBBBBBBBBBBBBB"]
	if res.Status != "succeeded" || res.Result["scheduled"] != false || a.jobsPaused() {
		t.Fatalf("result %+v", res)
	}
}

func TestReportCarriesRestartAndUpgradeState(t *testing.T) {
	a := testAgent(t)
	flag := filepath.Join(t.TempDir(), "reboot-required")
	a.RebootRequiredFile = flag
	if r := a.report(context.Background()); r.RebootRequired || r.AgentUpgrade != nil {
		t.Fatalf("report %+v", r)
	}
	_ = os.WriteFile(flag, nil, 0o644)
	_ = os.MkdirAll(upgrade.Dir(a.Store.Dir), 0o700)
	_ = os.WriteFile(filepath.Join(upgrade.Dir(a.Store.Dir), "status.json"), []byte(`{"version":"v0.3.0","status":"rolled_back","error":"nope","finished_at":1}`), 0o644)
	r := a.report(context.Background())
	if !r.RebootRequired || r.AgentUpgrade == nil || r.AgentUpgrade.Status != "rolled_back" {
		t.Fatalf("report %+v", r)
	}
}
