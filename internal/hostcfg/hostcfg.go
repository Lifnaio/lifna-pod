// Package hostcfg is the root-owned host setup the agent needs around it: its systemd units, the
// updater that swaps the agent binary, and the nightly restart that applies security updates.
// Each release ships its own copy, so upgrading the agent also refreshes these files.
package hostcfg

import (
	"bytes"
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

//go:embed units/*
var units embed.FS

// UpdatePathUnit is how the agent tells whether this host can install upgrades it stages.
const UpdatePathUnit = "/etc/systemd/system/lifna-pod-update.path"

// RebootRequiredFile is written by Ubuntu's update-notifier when an installed package needs a restart.
const RebootRequiredFile = "/var/run/reboot-required"

// SSHDropIn turns off password logins. sshd reads sshd_config.d in name order and keeps the first value.
const SSHDropIn = "/etc/ssh/sshd_config.d/10-lifna-pod.conf"

// DockerDaemonConfig is where log rotation and live restore are set for every container on the Pod.
const DockerDaemonConfig = "/etc/docker/daemon.json"

// BusyFile is touched by the agent while it runs a job, so the nightly restart waits for it.
const BusyFile = "busy"

var systemdUnits = []string{
	"lifna-pod.service",
	"lifna-pod-update.path",
	"lifna-pod-update.service",
	"lifna-pod-reboot.service",
	"lifna-pod-reboot.timer",
}

// Runner runs a host command. Tests replace it.
type Runner func(ctx context.Context, name string, args ...string) error

// ExecRunner runs commands for real and streams their output to the log.
func ExecRunner(ctx context.Context, name string, args ...string) error {
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// Host is where the files go. Root is "/" on a real server and a temp dir in tests.
type Host struct {
	Root     string
	StateDir string
	Run      Runner
	Logger   *slog.Logger
	// LookupUser finds the agent's account; tests return their own uid.
	LookupUser func(name string) (uid, gid int, err error)
}

// Default is the real server.
func Default(stateDir string) Host {
	return Host{Root: "/", StateDir: stateDir, Run: ExecRunner, Logger: slog.Default(), LookupUser: lookupUser}
}

func lookupUser(name string) (int, int, error) {
	u, err := user.Lookup(name)
	if err != nil {
		return 0, 0, err
	}
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)
	return uid, gid, nil
}

func (h Host) path(p string) string { return filepath.Join(h.Root, p) }

// Install writes the units and apt settings, and enables the updater and the restart timer.
// It never restarts the agent: the installer and the updater decide when that happens.
func (h Host) Install(ctx context.Context) error {
	for _, name := range systemdUnits {
		if err := h.writeEmbedded(name, filepath.Join("/etc/systemd/system", name)); err != nil {
			return err
		}
	}
	if err := h.writeEmbedded("52lifna-pod-upgrades", "/etc/apt/apt.conf.d/52lifna-pod-upgrades"); err != nil {
		return err
	}
	if _, err := os.Stat(h.path("/usr/bin/unattended-upgrade")); err != nil {
		h.Logger.Info("installing unattended-upgrades")
		if err := h.Run(ctx, "apt-get", "install", "-y", "-q", "unattended-upgrades"); err != nil {
			h.Logger.Warn("could not install unattended-upgrades; security updates will not install by themselves", "error", err)
		}
	}
	// Ubuntu's package turns on its sshd jail by itself.
	if _, err := os.Stat(h.path("/usr/bin/fail2ban-server")); err != nil {
		h.Logger.Info("installing fail2ban")
		if err := h.Run(ctx, "apt-get", "install", "-y", "-q", "fail2ban"); err != nil {
			h.Logger.Warn("could not install fail2ban; SSH has no brute-force protection", "error", err)
		}
	}
	h.hardenSSH(ctx)
	h.configureDocker(ctx)

	uid, gid, err := h.LookupUser("lifna-pod")
	if err != nil {
		return fmt.Errorf("the lifna-pod user is missing: %w", err)
	}
	upgradeDir := filepath.Join(h.path(h.StateDir), "upgrade")
	if err := os.MkdirAll(upgradeDir, 0o700); err != nil {
		return err
	}
	if err := os.Chown(upgradeDir, uid, gid); err != nil {
		return err
	}

	for _, args := range [][]string{
		{"daemon-reload"},
		{"enable", "lifna-pod.service"},
		{"enable", "--now", "lifna-pod-update.path", "lifna-pod-reboot.timer"},
	} {
		if err := h.Run(ctx, "systemctl", args...); err != nil {
			return err
		}
	}
	return nil
}

// hardenSSH is best effort: a Pod with a broken sshd config is worse than one that still allows passwords.
func (h Host) hardenSSH(ctx context.Context) {
	if !hasAuthorizedKey(h.path("/root/.ssh/authorized_keys")) {
		h.Logger.Warn("root has no authorized SSH key, so password logins stay as they are")
		return
	}
	if err := h.writeEmbedded("10-lifna-pod.conf", SSHDropIn); err != nil {
		h.Logger.Warn("could not write the SSH settings", "error", err)
		return
	}
	if err := h.Run(ctx, "sshd", "-t"); err != nil {
		h.Logger.Warn("sshd rejected the Lifna SSH settings; removing them", "error", err)
		_ = os.Remove(h.path(SSHDropIn))
		return
	}
	// Existing sessions survive a reload, and socket-activated sshd reads the config per connection anyway.
	if err := h.Run(ctx, "systemctl", "try-reload-or-restart", "ssh.service"); err != nil {
		h.Logger.Warn("could not reload sshd; the SSH settings apply from the next restart", "error", err)
	}
}

func hasAuthorizedKey(path string) bool {
	raw, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line != "" && !strings.HasPrefix(line, "#") {
			return true
		}
	}
	return false
}

// configureDocker adds log rotation, so one noisy site can't fill the disk, and live restore, so an
// unattended Docker upgrade doesn't stop every site. Settings an operator chose are left alone.
// Docker is reloaded, never restarted; log rotation reaches a container when it is next created.
func (h Host) configureDocker(ctx context.Context) {
	path := h.path(DockerDaemonConfig)
	cfg := map[string]any{}
	raw, err := os.ReadFile(path)
	if err == nil && len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, &cfg); err != nil {
			h.Logger.Warn("leaving Docker's daemon.json alone because it isn't valid JSON", "error", err)
			return
		}
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		h.Logger.Warn("could not read Docker's daemon.json", "error", err)
		return
	}

	changed := false
	driver, _ := cfg["log-driver"].(string)
	if _, set := cfg["log-opts"]; !set && (driver == "" || driver == "json-file" || driver == "local") {
		cfg["log-opts"] = map[string]any{"max-size": "10m", "max-file": "3"}
		changed = true
	}
	if _, set := cfg["live-restore"]; !set {
		cfg["live-restore"] = true
		changed = true
	}
	if !changed {
		return
	}
	out, _ := json.MarshalIndent(cfg, "", "  ")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		h.Logger.Warn("could not write Docker's daemon.json", "error", err)
		return
	}
	tmp := path + ".lifna-tmp"
	if err := os.WriteFile(tmp, append(out, '\n'), 0o644); err != nil {
		h.Logger.Warn("could not write Docker's daemon.json", "error", err)
		return
	}
	if err := os.Rename(tmp, path); err != nil {
		h.Logger.Warn("could not write Docker's daemon.json", "error", err)
		return
	}
	if err := h.Run(ctx, "systemctl", "reload", "docker.service"); err != nil {
		h.Logger.Warn("could not reload Docker; its new settings apply from the next restart", "error", err)
	}
}

func (h Host) writeEmbedded(name, dest string) error {
	raw, err := units.ReadFile("units/" + name)
	if err != nil {
		return err
	}
	dest = h.path(dest)
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		return err
	}
	tmp := dest + ".lifna-tmp"
	if err := os.WriteFile(tmp, raw, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, dest)
}

// RebootPolicy says how long the nightly restart waits for a running job before giving up until tomorrow.
type RebootPolicy struct {
	MaxWait  time.Duration
	Poll     time.Duration
	StaleJob time.Duration
}

// DefaultRebootPolicy fits inside a quiet hour.
var DefaultRebootPolicy = RebootPolicy{MaxWait: 30 * time.Minute, Poll: 30 * time.Second, StaleJob: 3 * time.Hour}

// RebootIfRequired restarts the server when a security update asked for it. Site containers run
// with --restart unless-stopped, so Docker brings them back when the server is up again.
func (h Host) RebootIfRequired(ctx context.Context, p RebootPolicy) (bool, error) {
	if _, err := os.Stat(h.path(RebootRequiredFile)); errors.Is(err, os.ErrNotExist) {
		h.Logger.Info("no restart needed")
		return false, nil
	}
	deadline := time.Now().Add(p.MaxWait)
	for h.busy(p.StaleJob) {
		if time.Now().After(deadline) {
			h.Logger.Warn("the agent is still busy; skipping tonight's restart")
			return false, nil
		}
		h.Logger.Info("waiting for the agent's current job or upgrade before restarting")
		select {
		case <-ctx.Done():
			return false, ctx.Err()
		case <-time.After(p.Poll):
		}
	}
	h.Logger.Warn("restarting to finish installing security updates", "packages", h.pendingPackages())
	return true, h.Run(ctx, "systemctl", "reboot")
}

func (h Host) busy(stale time.Duration) bool {
	dir := h.path(h.StateDir)
	if info, err := os.Stat(filepath.Join(dir, BusyFile)); err == nil && time.Since(info.ModTime()) < stale {
		return true
	}
	_, err := os.Stat(filepath.Join(dir, "upgrade", "request.json"))
	return err == nil
}

func (h Host) pendingPackages() string {
	f, err := os.Open(h.path(RebootRequiredFile + ".pkgs"))
	if err != nil {
		return ""
	}
	defer f.Close()
	raw, _ := io.ReadAll(io.LimitReader(f, 4096))
	return strings.Join(strings.Fields(string(raw)), " ")
}
