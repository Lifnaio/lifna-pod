package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/lifnaio/lifna-pod/internal/hostcfg"
	"github.com/lifnaio/lifna-pod/internal/protocol"
	"github.com/lifnaio/lifna-pod/internal/state"
)

const resultCacheTTL = 24 * time.Hour

// jobKeepAlive is how often a running job tells Core it is still going. Core gives up on a job it
// hasn't heard from for its lease (two minutes by default), and one step can take far longer.
const jobKeepAlive = 30 * time.Second

// runJobs polls Core for signed jobs and runs them one at a time.
func (a *Agent) runJobs(ctx context.Context, st state.State) {
	pub, err := base64.StdEncoding.DecodeString(st.JobSigningPublicKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		a.Logger.Error("pinned job signing key is invalid; not running jobs")
		return
	}
	wait := 5 * time.Second
	failures := 0
	for {
		if a.Store.Disconnected() {
			return
		}
		if a.jobsPaused() {
			select {
			case <-ctx.Done():
				return
			case <-time.After(5 * time.Second):
			}
			continue
		}
		next, err := a.PollOnce(ctx, st, pub)
		if err != nil {
			failures++
			a.Logger.Warn("job poll failed", "error", err, "attempt", failures)
		} else {
			failures = 0
			wait = next
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff(wait, failures)):
		}
	}
}

// PollOnce leases at most one job, runs it, and reports the result. It returns how long to wait.
func (a *Agent) PollOnce(ctx context.Context, st state.State, pub ed25519.PublicKey) (time.Duration, error) {
	key, err := a.Store.LoadOrCreateKey()
	if err != nil {
		return 0, err
	}
	req, err := a.signedRequest(ctx, key, st, http.MethodPost, "/api/pod/v1/jobs/lease", []byte("{}"))
	if err != nil {
		return 0, err
	}
	var lease protocol.Lease
	if err := a.do(req, http.StatusOK, &lease); err != nil {
		return 0, err
	}
	poll := time.Duration(max(lease.PollSeconds, 1)) * time.Second
	if lease.Job == nil {
		return poll, nil
	}

	job, err := protocol.VerifyJob(pub, *lease.Job)
	if err != nil {
		// Never run an unverified job, and never report on it either: its id can't be trusted.
		return poll, fmt.Errorf("refused job: %w", err)
	}
	return 0, a.execute(ctx, st, key, job)
}

func (a *Agent) execute(ctx context.Context, st state.State, key ed25519.PrivateKey, job protocol.Job) error {
	finish := func(res protocol.JobResult) error { return a.complete(ctx, st, key, job.JobID, res) }

	if job.PodID != st.ServerID {
		return finish(protocol.JobResult{Status: "failed", Error: "job is addressed to another Pod"})
	}
	if job.ExpiresAt != 0 && a.Now().Unix() > job.ExpiresAt {
		return finish(protocol.JobResult{Status: "failed", Error: "job lease expired before it started"})
	}
	capability := job.Operation + "@" + strconv.Itoa(job.OperationVersion)
	handler, ok := a.Ops[capability]
	if !ok {
		return finish(protocol.JobResult{Status: "failed", Error: "this Pod does not support " + capability})
	}
	// Upgrades aren't served from the cache: a rerun must look at the version actually running now.
	if cached, ok := a.cachedResult(job.IdempotencyKey); ok && capability != UpgradeCapability {
		return finish(cached)
	}

	a.setBusy(true)
	defer a.setBusy(false)

	timeout := time.Duration(max(job.TimeoutSeconds, 1)) * time.Second
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	rep := &reporter{agent: a, ctx: ctx, st: st, key: key, jobID: job.JobID, cancel: cancel}
	rep.Log("info", "started "+capability)

	stopKeepAlive := rep.keepAlive(a.JobKeepAlive)
	result, runErr := handler(runCtx, job.Params, rep)
	stopKeepAlive()
	rep.flush()

	var res protocol.JobResult
	switch {
	case runErr == nil:
		res = protocol.JobResult{Status: "succeeded", Result: result}
	case rep.cancelled():
		res = protocol.JobResult{Status: "cancelled", Error: "cancelled by Core: " + runErr.Error(), Result: result}
	case errors.Is(runCtx.Err(), context.DeadlineExceeded):
		res = protocol.JobResult{Status: "timed_out", Error: fmt.Sprintf("operation exceeded %s: %s", timeout, runErr), Result: result}
	default:
		// A failed operation can still say what it left behind, such as a runner refresh that rolled back.
		res = protocol.JobResult{Status: "failed", Error: runErr.Error(), Result: result}
	}
	if res.Status == "succeeded" && capability != UpgradeCapability {
		a.cacheResult(job.IdempotencyKey, res)
	}
	err := finish(res)
	if capability == UpgradeCapability && res.Status == "succeeded" && res.Result["scheduled"] == true {
		a.handOverUpgrade()
	}
	return err
}

func (a *Agent) setBusy(on bool) {
	path := filepath.Join(a.Store.Dir, hostcfg.BusyFile)
	if on {
		_ = os.WriteFile(path, []byte(strconv.FormatInt(a.Now().Unix(), 10)+"\n"), 0o600)
		return
	}
	_ = os.Remove(path)
}

// maxErrorLength is what Core accepts. It refuses a longer report altogether, and then waits for the
// job until it times out.
const maxErrorLength = 4000

// shortenError keeps both ends: the start says which step failed, and the end is where a command says why.
func shortenError(message string) string {
	text := []rune(strings.ToValidUTF8(message, ""))
	if len(text) <= maxErrorLength {
		return string(text)
	}
	const start = 500
	return string(text[:start]) + "…" + string(text[len(text)-(maxErrorLength-start-1):])
}

func (a *Agent) complete(ctx context.Context, st state.State, key ed25519.PrivateKey, jobID string, res protocol.JobResult) error {
	res.Error = shortenError(res.Error)
	body, err := json.Marshal(res)
	if err != nil {
		return err
	}
	var lastErr error
	for attempt := 0; attempt < 5; attempt++ {
		req, err := a.signedRequest(ctx, key, st, http.MethodPost, "/api/pod/v1/jobs/"+jobID+"/complete", body)
		if err != nil {
			return err
		}
		var out map[string]any
		if lastErr = a.do(req, http.StatusOK, &out); lastErr == nil || errors.Is(lastErr, ErrRejected) {
			return lastErr
		}
		select {
		case <-ctx.Done():
			return lastErr
		case <-time.After(time.Duration(attempt+1) * 2 * time.Second):
		}
	}
	return lastErr
}

func (a *Agent) cachePath(idempotencyKey string) string {
	sum := sha256.Sum256([]byte(idempotencyKey))
	return filepath.Join(a.Store.Dir, "results", hex.EncodeToString(sum[:])+".json")
}

func (a *Agent) cachedResult(idempotencyKey string) (protocol.JobResult, bool) {
	var res protocol.JobResult
	path := a.cachePath(idempotencyKey)
	info, err := os.Stat(path)
	if err != nil || a.Now().Sub(info.ModTime()) > resultCacheTTL {
		return res, false
	}
	raw, err := os.ReadFile(path)
	if err != nil || json.Unmarshal(raw, &res) != nil {
		return res, false
	}
	return res, true
}

func (a *Agent) cacheResult(idempotencyKey string, res protocol.JobResult) {
	path := a.cachePath(idempotencyKey)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return
	}
	raw, err := json.Marshal(res)
	if err == nil {
		_ = os.WriteFile(path, raw, 0o600)
	}
}

// reporter batches progress and logs into signed job events and watches for cancellation.
type reporter struct {
	agent    *Agent
	ctx      context.Context
	st       state.State
	key      ed25519.PrivateKey
	jobID    string
	cancel   context.CancelFunc
	sending  sync.Mutex // one event at a time: Core drops an event that arrives after a later one
	mu       sync.Mutex
	seq      int
	step     string
	progress *int
	logs     []protocol.LogLine
	stopped  bool
}

func (r *reporter) Progress(step string, percent int) {
	r.mu.Lock()
	r.step, r.progress = step, &percent
	r.mu.Unlock()
	r.flush()
}

func (r *reporter) Log(level, message string) {
	r.mu.Lock()
	r.logs = append(r.logs, protocol.LogLine{Level: level, Step: r.step, Message: message})
	full := len(r.logs) >= 50
	r.mu.Unlock()
	if full {
		r.flush()
	}
}

func (r *reporter) cancelled() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.stopped
}

// keepAlive repeats the current step to Core until the returned function is called, which also
// lets a cancel reach a job in the middle of a long step.
func (r *reporter) keepAlive(every time.Duration) (stop func()) {
	done := make(chan struct{})
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		t := time.NewTicker(every)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-r.ctx.Done():
				return
			case <-t.C:
				r.flush()
			}
		}
	}()
	return func() {
		close(done)
		<-finished
	}
}

func (r *reporter) flush() {
	r.sending.Lock()
	defer r.sending.Unlock()
	r.mu.Lock()
	r.seq++
	ev := protocol.JobEvent{Sequence: r.seq, Progress: r.progress, Step: r.step, Logs: r.logs}
	if ev.Logs == nil {
		ev.Logs = []protocol.LogLine{}
	}
	r.logs = nil
	r.mu.Unlock()

	body, err := json.Marshal(ev)
	if err != nil {
		return
	}
	req, err := r.agent.signedRequest(r.ctx, r.key, r.st, http.MethodPost, "/api/pod/v1/jobs/"+r.jobID+"/events", body)
	if err != nil {
		return
	}
	var resp protocol.JobEventResponse
	if err := r.agent.do(req, http.StatusOK, &resp); err != nil {
		r.agent.Logger.Warn("job event not delivered", "job", r.jobID, "error", err)
		return
	}
	if resp.Cancel {
		r.mu.Lock()
		r.stopped = true
		r.mu.Unlock()
		r.cancel()
	}
}
