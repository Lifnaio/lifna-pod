// Package agent talks to Lifna Core: it enrols the Pod and sends signed heartbeats.
// It only ever dials out; nothing here listens on a port.
package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/lifnaio/lifna-pod/internal/facts"
	"github.com/lifnaio/lifna-pod/internal/hostcfg"
	"github.com/lifnaio/lifna-pod/internal/ops"
	"github.com/lifnaio/lifna-pod/internal/protocol"
	"github.com/lifnaio/lifna-pod/internal/state"
	"github.com/lifnaio/lifna-pod/internal/upgrade"
)

// Version is set at build time with -ldflags "-X github.com/lifnaio/lifna-pod/internal/agent.Version=…".
var Version = "0.1.0-dev"

// ErrRejected means Core refused the Pod's identity (revoked, unknown or bad signature).
var ErrRejected = errors.New("core rejected this pod")

// Agent holds what every request needs.
type Agent struct {
	Store state.Store
	Facts facts.Collector
	// Services is nil in tests that don't measure containers.
	Services *facts.ServiceSampler
	Ops      ops.Registry
	HTTP     *http.Client
	// Downloads fetches release binaries, which take longer than a Core request.
	Downloads *http.Client
	Logger    *slog.Logger
	Now       func() time.Time
	// JobKeepAlive is how often a running job reports to Core. Tests shorten it.
	JobKeepAlive time.Duration
	// Arch picks the release binary an upgrade downloads.
	Arch string
	// RebootRequiredFile is reported to Core so it can show a restart is pending.
	RebootRequiredFile string
	// Recover settles runner refreshes an earlier agent process left unfinished, before any job runs.
	Recover func(ctx context.Context)
	// jobsPausedUntil holds job polling while the updater swaps the binary and restarts the agent.
	jobsPausedUntil atomic.Int64
}

// New returns an agent with production defaults.
func New(store state.Store) *Agent {
	a := &Agent{
		Store:              store,
		Facts:              facts.Default(),
		Services:           facts.DefaultServices(),
		Ops:                ops.Default(ops.CLI{}, ops.WithStateDir(store.Dir)),
		HTTP:               &http.Client{Timeout: 30 * time.Second},
		Downloads:          &http.Client{Timeout: 10 * time.Minute},
		Logger:             slog.Default(),
		Now:                time.Now,
		JobKeepAlive:       jobKeepAlive,
		Arch:               runtime.GOARCH,
		RebootRequiredFile: hostcfg.RebootRequiredFile,
	}
	a.Recover = func(ctx context.Context) {
		ops.RecoverRunnerTransactions(ctx, ops.CLI{}, store.Dir, func(level, message string) {
			if level == "error" {
				a.Logger.Error(message)
			} else {
				a.Logger.Info(message)
			}
		})
	}
	// Only advertised where the root updater is installed, so Core never sends an upgrade nothing can apply.
	if _, err := os.Stat(hostcfg.UpdatePathUnit); err == nil {
		a.Ops[UpgradeCapability] = a.upgradeAgent()
	}
	return a
}

// ValidateCoreURL refuses plain HTTP except to loopback, so a Pod never sends its reports in clear text.
func ValidateCoreURL(raw string) (string, error) {
	u, err := url.Parse(strings.TrimRight(raw, "/"))
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("invalid Core URL %q", raw)
	}
	host := u.Hostname()
	loopback := host == "localhost" || host == "127.0.0.1" || host == "::1"
	if u.Scheme != "https" && !(u.Scheme == "http" && loopback) {
		return "", fmt.Errorf("Core URL must use https (plain http is only allowed for localhost)")
	}
	return u.String(), nil
}

func (a *Agent) report(ctx context.Context) protocol.Report {
	r := protocol.Report{PodVersion: Version, Capabilities: a.Ops.Capabilities(), Capacity: a.Facts.Capacity(ctx)}
	if a.RebootRequiredFile != "" {
		_, err := os.Stat(a.RebootRequiredFile)
		r.RebootRequired = err == nil
	}
	r.AgentUpgrade = upgrade.ReadStatus(a.Store.Dir)
	return r
}

// Enrol registers this host with Core using a single-use token, and saves the result.
func (a *Agent) Enrol(ctx context.Context, coreURL, token string) (state.State, error) {
	coreURL, err := ValidateCoreURL(coreURL)
	if err != nil {
		return state.State{}, err
	}
	key, err := a.Store.LoadOrCreateKey()
	if err != nil {
		return state.State{}, fmt.Errorf("loading pod key: %w", err)
	}
	body, err := json.Marshal(protocol.EnrolRequest{
		Token:            token,
		PublicKey:        base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey)),
		ProtocolVersions: protocol.SupportedVersions,
		Report:           a.report(ctx),
	})
	if err != nil {
		return state.State{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, coreURL+"/api/pod/v1/enrol", bytes.NewReader(body))
	if err != nil {
		return state.State{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	var resp protocol.EnrolResponse
	if err := a.do(req, http.StatusCreated, &resp); err != nil {
		return state.State{}, fmt.Errorf("enrolment failed: %w", err)
	}
	st := state.State{
		CoreURL:                  coreURL,
		ServerID:                 resp.ServerID,
		ServerSlug:               resp.ServerSlug,
		ProtocolVersion:          resp.ProtocolVersion,
		HeartbeatIntervalSeconds: resp.HeartbeatIntervalSeconds,
		JobSigningPublicKey:      resp.JobSigningPublicKey,
		JobSigningKeyID:          resp.JobSigningKeyID,
	}
	if err := a.Store.Save(st); err != nil {
		return st, err
	}
	return st, a.Store.SetDisconnected(false)
}

// Heartbeat sends one signed report and returns the interval Core asks for.
func (a *Agent) Heartbeat(ctx context.Context, st state.State) (time.Duration, error) {
	key, err := a.Store.LoadOrCreateKey()
	if err != nil {
		return 0, err
	}
	report := a.report(ctx)
	if a.Services != nil {
		report.Services = a.Services.Sample(ctx)
	}
	body, err := json.Marshal(report)
	if err != nil {
		return 0, err
	}
	req, err := a.signedRequest(ctx, key, st, http.MethodPost, "/api/pod/v1/heartbeat", body)
	if err != nil {
		return 0, err
	}
	var resp protocol.HeartbeatResponse
	if err := a.do(req, http.StatusOK, &resp); err != nil {
		return 0, err
	}
	return interval(resp.HeartbeatIntervalSeconds), nil
}

func (a *Agent) signedRequest(ctx context.Context, key ed25519.PrivateKey, st state.State, method, path string, body []byte) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, method, st.CoreURL+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	nonce, err := protocol.NewNonce()
	if err != nil {
		return nil, err
	}
	ts := strconv.FormatInt(a.Now().Unix(), 10)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-Lifna-Pod", strconv.FormatInt(st.ServerID, 10))
	req.Header.Set("X-Lifna-Timestamp", ts)
	req.Header.Set("X-Lifna-Nonce", nonce)
	req.Header.Set("X-Lifna-Signature", protocol.Sign(key, method, req.URL.RequestURI(), ts, nonce, body))
	return req, nil
}

func (a *Agent) do(req *http.Request, want int, out any) error {
	resp, err := a.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != want {
		var e struct {
			Error   string `json:"error"`
			Message string `json:"message"`
		}
		_ = json.Unmarshal(raw, &e)
		msg := e.Error
		if msg == "" {
			msg = e.Message
		}
		if resp.StatusCode == http.StatusUnauthorized {
			return fmt.Errorf("%w: %s", ErrRejected, msg)
		}
		return fmt.Errorf("core answered %d: %s", resp.StatusCode, msg)
	}
	return json.Unmarshal(raw, out)
}

// Run sends heartbeats until ctx ends or the operator disconnects. Sites are never touched here,
// so they keep serving whether or not Core is reachable.
func (a *Agent) Run(ctx context.Context) error {
	st, err := a.Store.Load()
	if err != nil {
		return err
	}
	if st.JobSigningPublicKey != "" {
		go func() {
			if a.Recover != nil {
				a.Recover(ctx)
			}
			a.runJobs(ctx, st)
		}()
	} else {
		a.Logger.Warn("Core gave no job signing key at enrolment; this Pod will only send heartbeats")
	}
	wait := interval(st.HeartbeatIntervalSeconds)
	failures := 0
	checkedIn := false
	for {
		if a.Store.Disconnected() {
			a.Logger.Warn("pod is disconnected from Core by its operator; not sending heartbeats")
			return nil
		}
		next, err := a.Heartbeat(ctx, st)
		switch {
		case err == nil:
			failures = 0
			wait = next
			if !checkedIn {
				checkedIn = true
				// The updater waits for this before it calls an upgrade good; without it, it rolls back.
				if err := upgrade.MarkHealthy(a.Store.Dir, Version); err != nil {
					a.Logger.Warn("could not record a healthy check-in", "error", err)
				}
			}
		case errors.Is(err, ErrRejected):
			failures++
			a.Logger.Error("Core rejected this Pod; it may have been revoked", "error", err)
		default:
			failures++
			a.Logger.Warn("heartbeat failed; Core may be unreachable", "error", err, "attempt", failures)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(backoff(wait, failures)):
		}
	}
}

func interval(seconds int) time.Duration {
	if seconds < 5 {
		seconds = 30
	}
	return time.Duration(seconds) * time.Second
}

func backoff(base time.Duration, failures int) time.Duration {
	d := base
	for i := 0; i < failures && d < 10*time.Minute; i++ {
		d *= 2
	}
	if d > 10*time.Minute {
		d = 10 * time.Minute
	}
	return d
}
