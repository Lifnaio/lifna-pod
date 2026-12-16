// Package upgrade replaces the agent with a newer release. The agent (unprivileged) downloads and
// checks the binary and stages a request; a root systemd unit installs it, restarts the agent and
// puts the old binary back if the new one does not check in with Core.
package upgrade

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/lifnaio/lifna-pod/internal/protocol"
)

const (
	stagedBinary = "lifna-pod.new"
	requestFile  = "request.json"
	pendingFile  = "request.json.pending"
	healthyFile  = "healthy"
	statusFile   = "status.json"
	maxBinary    = 200 << 20
)

var (
	versionPattern = regexp.MustCompile(`^v\d+\.\d+\.\d+(-[0-9A-Za-z.]+)?$`)
	sha256Pattern  = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// Params is what Core sends in an agent.upgrade job.
type Params struct {
	Version string            `json:"version"`
	URL     string            `json:"url"`
	SHA256  map[string]string `json:"sha256"`
}

// Request is what the agent hands the root updater.
type Request struct {
	Version string `json:"version"`
	From    string `json:"from"`
	SHA256  string `json:"sha256"`
}

// Status is the outcome of the last upgrade, reported to Core with every heartbeat.
type Status = protocol.UpgradeStatus

// Dir is where upgrade files live inside the agent's state directory.
func Dir(stateDir string) string { return filepath.Join(stateDir, "upgrade") }

// Bare strips the leading v, so a release tag compares with the agent's built-in version.
func Bare(version string) string { return strings.TrimPrefix(version, "v") }

// Validate refuses anything but a release tag, an https download base and a hash for this architecture.
func (p Params) Validate(arch string) (string, error) {
	if !versionPattern.MatchString(p.Version) {
		return "", errors.New("params.version must be a release tag like v0.3.0")
	}
	u, err := url.Parse(p.URL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.RawQuery != "" || u.User != nil {
		return "", errors.New("params.url must be an https URL with no query string")
	}
	sum := strings.ToLower(p.SHA256[arch])
	if !sha256Pattern.MatchString(sum) {
		return "", fmt.Errorf("params.sha256 has no checksum for linux/%s", arch)
	}
	return sum, nil
}

// Stage downloads the release binary, checks it against the hash Core signed, and leaves a pending
// request. Nothing happens on the host until Commit, which the agent calls after reporting back.
func Stage(ctx context.Context, client *http.Client, stateDir, arch, current string, p Params) (Request, error) {
	sum, err := p.Validate(arch)
	if err != nil {
		return Request{}, err
	}
	dir := Dir(stateDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return Request{}, err
	}
	binURL := strings.TrimRight(p.URL, "/") + "/lifna-pod_linux_" + arch
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, binURL, nil)
	if err != nil {
		return Request{}, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return Request{}, fmt.Errorf("downloading %s: %w", binURL, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return Request{}, fmt.Errorf("downloading %s: HTTP %d", binURL, resp.StatusCode)
	}

	tmp, err := os.CreateTemp(dir, ".download-*")
	if err != nil {
		return Request{}, err
	}
	defer os.Remove(tmp.Name())
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(resp.Body, maxBinary+1))
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return Request{}, fmt.Errorf("downloading %s: %w", binURL, err)
	}
	if n > maxBinary {
		return Request{}, errors.New("release binary is implausibly large")
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != sum {
		return Request{}, fmt.Errorf("release binary checksum %s does not match %s", got, sum)
	}
	if err := os.Rename(tmp.Name(), filepath.Join(dir, stagedBinary)); err != nil {
		return Request{}, err
	}

	r := Request{Version: p.Version, From: current, SHA256: sum}
	raw, _ := json.Marshal(r)
	return r, os.WriteFile(filepath.Join(dir, pendingFile), raw, 0o600)
}

// Commit hands a staged upgrade to the root updater, which restarts the agent shortly after.
func Commit(stateDir string) error {
	dir := Dir(stateDir)
	return os.Rename(filepath.Join(dir, pendingFile), filepath.Join(dir, requestFile))
}

// MarkHealthy records that this version has checked in with Core, which is what the updater waits for.
func MarkHealthy(stateDir, version string) error {
	dir := Dir(stateDir)
	if _, err := os.Stat(dir); err != nil {
		return nil
	}
	return os.WriteFile(filepath.Join(dir, healthyFile), []byte(Bare(version)+"\n"), 0o600)
}

// ReadStatus returns the last upgrade outcome, or nil if this Pod never upgraded itself.
func ReadStatus(stateDir string) *Status {
	raw, err := os.ReadFile(filepath.Join(Dir(stateDir), statusFile))
	if err != nil {
		return nil
	}
	var s Status
	if json.Unmarshal(raw, &s) != nil || s.Version == "" {
		return nil
	}
	return &s
}

// Applier installs a staged upgrade. It runs as root from lifna-pod-update.service.
type Applier struct {
	StateDir string
	Binary   string
	// Run runs a host command (systemctl, or the new binary) and returns its combined output.
	Run           func(ctx context.Context, name string, args ...string) ([]byte, error)
	HealthTimeout time.Duration
	Poll          time.Duration
	Logger        *slog.Logger
	Now           func() time.Time
}

// DefaultApplier is the real server.
func DefaultApplier(stateDir string) Applier {
	return Applier{
		StateDir: stateDir,
		Binary:   "/usr/local/bin/lifna-pod",
		Run: func(ctx context.Context, name string, args ...string) ([]byte, error) {
			return exec.CommandContext(ctx, name, args...).CombinedOutput()
		},
		HealthTimeout: 3 * time.Minute,
		Poll:          2 * time.Second,
		Logger:        slog.Default(),
		Now:           time.Now,
	}
}

// Apply installs the staged request, if there is one, and records the outcome.
func (a Applier) Apply(ctx context.Context) Status {
	dir := Dir(a.StateDir)
	raw, err := os.ReadFile(filepath.Join(dir, requestFile))
	if errors.Is(err, os.ErrNotExist) {
		return Status{}
	}
	// Removed first so the path unit can't start this again in a loop whatever happens next.
	_ = os.Remove(filepath.Join(dir, requestFile))
	var req Request
	if err == nil {
		err = json.Unmarshal(raw, &req)
	}
	if err == nil && (!versionPattern.MatchString(req.Version) || !sha256Pattern.MatchString(req.SHA256)) {
		err = errors.New("upgrade request is malformed")
	}
	if err != nil {
		return a.finish(Status{Version: req.Version, From: req.From, Status: "failed", Error: err.Error()})
	}
	a.Logger.Info("upgrading the agent", "from", req.From, "to", req.Version)

	next := a.Binary + ".new"
	previous := a.Binary + ".previous"
	// Copied out of the agent-writable directory before checking, so it can't change after the check.
	if err := copyFile(filepath.Join(dir, stagedBinary), next, 0o755); err != nil {
		return a.fail(req, "copying the staged binary: "+err.Error())
	}
	if got, err := fileSHA256(next); err != nil || got != req.SHA256 {
		_ = os.Remove(next)
		return a.fail(req, "the staged binary does not match the checksum Core signed")
	}
	if out, err := a.Run(ctx, next, "version"); err != nil || !strings.Contains(string(out), "lifna-pod "+Bare(req.Version)+" ") {
		_ = os.Remove(next)
		return a.fail(req, "the new binary does not run or reports another version: "+strings.TrimSpace(string(out)))
	}
	if err := copyFile(a.Binary, previous, 0o755); err != nil {
		_ = os.Remove(next)
		return a.fail(req, "keeping the current binary for rollback: "+err.Error())
	}
	_ = os.Remove(filepath.Join(dir, healthyFile))
	if err := os.Rename(next, a.Binary); err != nil {
		return a.fail(req, "installing the new binary: "+err.Error())
	}

	if out, err := a.Run(ctx, a.Binary, "install-host-config"); err != nil {
		return a.rollback(ctx, req, "the new release could not set up the host: "+strings.TrimSpace(string(out)))
	}
	if out, err := a.Run(ctx, "systemctl", "restart", "lifna-pod.service"); err != nil {
		return a.rollback(ctx, req, "restarting the agent: "+strings.TrimSpace(string(out)))
	}
	if !a.waitHealthy(ctx, req.Version) {
		return a.rollback(ctx, req, fmt.Sprintf("the new agent did not check in with Core within %s", a.HealthTimeout))
	}
	_ = os.Remove(filepath.Join(dir, stagedBinary))
	a.Logger.Info("agent upgraded", "version", req.Version)
	return a.finish(Status{Version: req.Version, From: req.From, Status: "succeeded"})
}

func (a Applier) waitHealthy(ctx context.Context, version string) bool {
	deadline := a.Now().Add(a.HealthTimeout)
	for {
		raw, err := os.ReadFile(filepath.Join(Dir(a.StateDir), healthyFile))
		if err == nil && strings.TrimSpace(string(raw)) == Bare(version) {
			return true
		}
		if a.Now().After(deadline) {
			return false
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(a.Poll):
		}
	}
}

func (a Applier) rollback(ctx context.Context, req Request, reason string) Status {
	a.Logger.Error("upgrade failed; putting the previous agent back", "reason", reason)
	previous := a.Binary + ".previous"
	if err := os.Rename(previous, a.Binary); err != nil {
		return a.fail(req, reason+"; rollback also failed: "+err.Error())
	}
	if out, err := a.Run(ctx, a.Binary, "install-host-config"); err != nil {
		a.Logger.Warn("previous agent could not restore its host setup", "output", strings.TrimSpace(string(out)))
	}
	if out, err := a.Run(ctx, "systemctl", "restart", "lifna-pod.service"); err != nil {
		return a.fail(req, reason+"; restarting the previous agent failed: "+strings.TrimSpace(string(out)))
	}
	return a.finish(Status{Version: req.Version, From: req.From, Status: "rolled_back", Error: reason})
}

func (a Applier) fail(req Request, reason string) Status {
	a.Logger.Error("upgrade failed", "reason", reason)
	return a.finish(Status{Version: req.Version, From: req.From, Status: "failed", Error: reason})
}

func (a Applier) finish(s Status) Status {
	s.FinishedAt = a.Now().Unix()
	if raw, err := json.Marshal(s); err == nil {
		_ = os.WriteFile(filepath.Join(Dir(a.StateDir), statusFile), raw, 0o644)
	}
	return s
}

func copyFile(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, io.LimitReader(in, maxBinary+1)); err != nil {
		out.Close()
		os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Chmod(tmp, mode); err != nil {
		return err
	}
	return os.Rename(tmp, dst)
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
