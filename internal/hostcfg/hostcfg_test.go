package hostcfg

import (
	"context"
	"encoding/json"
	"errors"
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
	_ = os.WriteFile(h.path("/usr/bin/fail2ban-server"), nil, 0o755)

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
	if rec.calls[0] != "apt-get install -y -q unattended-upgrades" || rec.calls[1] != "apt-get install -y -q fail2ban" {
		t.Errorf("calls %v", rec.calls)
	}
}

func TestInstallTurnsOffSSHPasswordsWhenRootHasAKey(t *testing.T) {
	h, rec := testHost(t)
	_ = os.MkdirAll(h.path("/root/.ssh"), 0o700)
	_ = os.WriteFile(h.path("/root/.ssh/authorized_keys"), []byte("# keys\nssh-ed25519 AAAA lifna-cloud\n"), 0o600)

	if err := h.Install(context.Background()); err != nil {
		t.Fatal(err)
	}
	conf, err := os.ReadFile(h.path(SSHDropIn))
	if err != nil || !strings.Contains(string(conf), "PasswordAuthentication no") || !strings.Contains(string(conf), "PermitRootLogin prohibit-password") {
		t.Fatalf("drop-in %q %v", conf, err)
	}
	got := strings.Join(rec.calls, "|")
	if !strings.Contains(got, "sshd -t|systemctl try-reload-or-restart ssh.service") {
		t.Errorf("calls %v", rec.calls)
	}
}

func TestInstallLeavesSSHAloneWithoutAnAuthorizedKey(t *testing.T) {
	h, rec := testHost(t)
	_ = os.MkdirAll(h.path("/root/.ssh"), 0o700)
	_ = os.WriteFile(h.path("/root/.ssh/authorized_keys"), []byte("# nothing yet\n\n"), 0o600)

	if err := h.Install(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(h.path(SSHDropIn)); !os.IsNotExist(err) {
		t.Errorf("drop-in written without a key: %v", err)
	}
	if strings.Contains(strings.Join(rec.calls, "|"), "sshd") {
		t.Errorf("calls %v", rec.calls)
	}
}

func TestInstallRemovesSSHSettingsThatSshdRejects(t *testing.T) {
	h, _ := testHost(t)
	_ = os.MkdirAll(h.path("/root/.ssh"), 0o700)
	_ = os.WriteFile(h.path("/root/.ssh/authorized_keys"), []byte("ssh-ed25519 AAAA op\n"), 0o600)
	var calls []string
	h.Run = func(_ context.Context, name string, args ...string) error {
		calls = append(calls, name+" "+strings.Join(args, " "))
		if name == "sshd" {
			return errors.New("bad config")
		}
		return nil
	}

	if err := h.Install(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(h.path(SSHDropIn)); !os.IsNotExist(err) {
		t.Errorf("rejected drop-in left in place: %v", err)
	}
	if strings.Contains(strings.Join(calls, "|"), "ssh.service") {
		t.Errorf("reloaded sshd after a failed check: %v", calls)
	}
}

func TestInstallAddsDockerLogRotationAndLiveRestore(t *testing.T) {
	h, rec := testHost(t)
	if err := h.Install(context.Background()); err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	raw, _ := os.ReadFile(h.path(DockerDaemonConfig))
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatalf("daemon.json %q: %v", raw, err)
	}
	opts, _ := cfg["log-opts"].(map[string]any)
	if opts["max-size"] != "10m" || opts["max-file"] != "3" || cfg["live-restore"] != true {
		t.Errorf("daemon.json %s", raw)
	}
	if !strings.Contains(strings.Join(rec.calls, "|"), "systemctl reload docker.service") {
		t.Errorf("calls %v", rec.calls)
	}
}

func TestInstallKeepsTheOperatorsDockerSettings(t *testing.T) {
	h, rec := testHost(t)
	_ = os.MkdirAll(h.path("/etc/docker"), 0o755)
	mine := `{"log-driver": "journald", "live-restore": false, "dns": ["1.1.1.1"]}`
	_ = os.WriteFile(h.path(DockerDaemonConfig), []byte(mine), 0o644)

	if err := h.Install(context.Background()); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(h.path(DockerDaemonConfig))
	if string(raw) != mine {
		t.Errorf("daemon.json changed to %s", raw)
	}
	if strings.Contains(strings.Join(rec.calls, "|"), "docker.service") {
		t.Errorf("calls %v", rec.calls)
	}
}

func TestInstallLeavesInvalidDockerSettingsAlone(t *testing.T) {
	h, _ := testHost(t)
	_ = os.MkdirAll(h.path("/etc/docker"), 0o755)
	_ = os.WriteFile(h.path(DockerDaemonConfig), []byte("{not json"), 0o644)

	if err := h.Install(context.Background()); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(h.path(DockerDaemonConfig))
	if string(raw) != "{not json" {
		t.Errorf("daemon.json changed to %s", raw)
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
