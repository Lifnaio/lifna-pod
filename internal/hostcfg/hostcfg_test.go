package hostcfg

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type recorder struct{ calls []string }

func (r *recorder) run(_ context.Context, name string, args ...string) error {
	r.calls = append(r.calls, name+" "+strings.Join(args, " "))
	return nil
}

func testHost(t *testing.T) (Host, *recorder) {
	rec := &recorder{}
	return Host{
		Root:     t.TempDir(),
		StateDir: "/etc/lifna-pod",
		Run:      rec.run,
		Logger:   slog.New(slog.NewTextHandler(io.Discard, nil)),
		LookupUser: func(string) (int, int, error) {
			return os.Getuid(), os.Getgid(), nil
		},
	}, rec
}

func TestInstallWritesUnitsAndEnablesTheUpdaterAndRestartTimer(t *testing.T) {
	h, rec := testHost(t)
	_ = os.MkdirAll(h.path("/usr/bin"), 0o755)
	_ = os.WriteFile(h.path("/usr/bin/unattended-upgrade"), nil, 0o755)

	if err := h.Install(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, name := range systemdUnits {
		if _, err := os.Stat(h.path("/etc/systemd/system/" + name)); err != nil {
			t.Errorf("%s not written", name)
		}
	}
	timer, _ := os.ReadFile(h.path("/etc/systemd/system/lifna-pod-reboot.timer"))
	if !strings.Contains(string(timer), "OnCalendar=*-*-* 04:00:00") {
		t.Errorf("timer %s", timer)
	}
	apt, _ := os.ReadFile(h.path("/etc/apt/apt.conf.d/52lifna-pod-upgrades"))
	if !strings.Contains(string(apt), `APT::Periodic::Unattended-Upgrade "1";`) {
		t.Errorf("apt config %s", apt)
	}
	if info, err := os.Stat(h.path("/etc/lifna-pod/upgrade")); err != nil || info.Mode().Perm() != 0o700 {
		t.Errorf("upgrade dir %v %v", info, err)
	}
	got := strings.Join(rec.calls, "|")
	if !strings.Contains(got, "systemctl enable --now lifna-pod-update.path lifna-pod-reboot.timer") || strings.Contains(got, "apt-get") || strings.Contains(got, "restart") {
		t.Errorf("calls %v", rec.calls)
	}
}

func TestInstallAddsUnattendedUpgradesWhenMissing(t *testing.T) {
	h, rec := testHost(t)
	if err := h.Install(context.Background()); err != nil {
		t.Fatal(err)
	}
	if rec.calls[0] != "apt-get install -y -q unattended-upgrades" {
		t.Errorf("calls %v", rec.calls)
	}
}

var quick = RebootPolicy{MaxWait: 30 * time.Millisecond, Poll: 5 * time.Millisecond, StaleJob: time.Hour}

func TestRebootOnlyWhenAnUpdateNeedsIt(t *testing.T) {
	h, rec := testHost(t)
	if rebooted, err := h.RebootIfRequired(context.Background(), quick); err != nil || rebooted || len(rec.calls) != 0 {
		t.Fatalf("rebooted without need: %v %v", rec.calls, err)
	}

	_ = os.MkdirAll(filepath.Dir(h.path(RebootRequiredFile)), 0o755)
	_ = os.WriteFile(h.path(RebootRequiredFile), []byte("*** System restart required ***\n"), 0o644)
	if rebooted, err := h.RebootIfRequired(context.Background(), quick); err != nil || !rebooted || rec.calls[0] != "systemctl reboot" {
		t.Fatalf("no reboot: %v %v", rec.calls, err)
	}
}

func TestRebootWaitsForARunningJobThenSkipsTonight(t *testing.T) {
	h, rec := testHost(t)
	_ = os.MkdirAll(filepath.Dir(h.path(RebootRequiredFile)), 0o755)
	_ = os.WriteFile(h.path(RebootRequiredFile), nil, 0o644)
	_ = os.MkdirAll(h.path("/etc/lifna-pod"), 0o700)
	_ = os.WriteFile(h.path("/etc/lifna-pod/busy"), nil, 0o600)

	if rebooted, _ := h.RebootIfRequired(context.Background(), quick); rebooted || len(rec.calls) != 0 {
		t.Fatalf("rebooted during a job: %v", rec.calls)
	}

	old := time.Now().Add(-2 * time.Hour)
	_ = os.Chtimes(h.path("/etc/lifna-pod/busy"), old, old)
	if rebooted, _ := h.RebootIfRequired(context.Background(), quick); !rebooted {
		t.Fatal("a stale busy marker blocked the restart")
	}
}

func TestLegacyServiceFileMatchesTheEmbeddedOne(t *testing.T) {
	legacy, err := os.ReadFile("../../deploy/lifna-pod.service")
	if err != nil {
		t.Fatal(err)
	}
	embedded, _ := units.ReadFile("units/lifna-pod.service")
	var kept []string
	for _, line := range strings.SplitAfter(string(legacy), "\n") {
		if !strings.HasPrefix(line, "#") {
			kept = append(kept, line)
		}
	}
	if strings.Join(kept, "") != string(embedded) {
		t.Fatal("deploy/lifna-pod.service and internal/hostcfg/units/lifna-pod.service differ")
	}
}
