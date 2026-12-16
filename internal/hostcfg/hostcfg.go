// Package hostcfg is the root-owned host setup the agent needs around it: its systemd units, the
// updater that swaps the agent binary, and the nightly restart that applies security updates.
// Each release ships its own copy, so upgrading the agent also refreshes these files.
package hostcfg

import (
	"context"
	"embed"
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
