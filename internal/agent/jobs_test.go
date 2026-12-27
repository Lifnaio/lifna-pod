package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lifnaio/lifna-pod/internal/ops"
	"github.com/lifnaio/lifna-pod/internal/protocol"
	"github.com/lifnaio/lifna-pod/internal/state"
)

type jobCore struct {
	mu        sync.Mutex
	signKey   ed25519.PrivateKey
	envelope  string
	signature string
	events    []protocol.JobEvent
	results   map[string]protocol.JobResult
	cancel    bool
}

func newJobCore(t *testing.T) *jobCore {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	return &jobCore{signKey: priv, results: map[string]protocol.JobResult{}}
}

func (c *jobCore) queue(job map[string]any, forger ed25519.PrivateKey) {
	raw, _ := json.Marshal(job)
	key := c.signKey
	if forger != nil {
		key = forger
	}
	c.envelope = string(raw)
	c.signature = base64.StdEncoding.EncodeToString(ed25519.Sign(key, []byte("lifna-job-v1\n"+c.envelope)))
}

func (c *jobCore) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	body, _ := io.ReadAll(r.Body)
	switch {
	case r.URL.Path == "/api/pod/v1/jobs/lease":
		if c.envelope == "" {
			_, _ = w.Write([]byte(`{"job":null,"poll_seconds":5}`))
			return
		}
		out, _ := json.Marshal(protocol.Lease{Job: &protocol.SignedJob{Envelope: c.envelope, Signature: c.signature, KeyID: "k", LeaseSeconds: 120}, PollSeconds: 5})
		c.envelope = ""
		_, _ = w.Write(out)
	case strings.HasSuffix(r.URL.Path, "/events"):
		var ev protocol.JobEvent
		_ = json.Unmarshal(body, &ev)
		c.events = append(c.events, ev)
		_, _ = w.Write([]byte(`{"cancel":` + map[bool]string{true: "true", false: "false"}[c.cancel] + `}`))
	case strings.HasSuffix(r.URL.Path, "/complete"):
		var res protocol.JobResult
		_ = json.Unmarshal(body, &res)
		id := strings.Split(r.URL.Path, "/")[5]
		c.results[id] = res
		_, _ = w.Write([]byte(`{"status":"` + res.Status + `"}`))
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func jobAgent(t *testing.T, core *jobCore, registry ops.Registry) (*Agent, state.State, *httptest.Server) {
	srv := httptest.NewServer(core)
	a := testAgent(t)
	a.Ops = registry
	st := state.State{CoreURL: srv.URL, ServerID: 42, JobSigningPublicKey: base64.StdEncoding.EncodeToString(core.signKey.Public().(ed25519.PublicKey))}
	return a, st, srv
}

func job(id, op string, params string) map[string]any {
	return map[string]any{"job_id": id, "pod_id": 42, "operation": op, "operation_version": 1, "params": json.RawMessage(params), "idempotency_key": "key-" + id, "attempt": 1, "timeout_seconds": 30, "expires_at": 0}
}

func echoRegistry(calls *int) ops.Registry {
	return ops.Registry{"test.echo@1": func(_ context.Context, p json.RawMessage, r ops.Reporter) (map[string]any, error) {
		*calls++
		r.Progress("echo", 50)
		r.Log("info", "echoing")
		var v map[string]any
		_ = json.Unmarshal(p, &v)
		return v, nil
	}}
}

func TestSignedJobRunsAndReports(t *testing.T) {
	core := newJobCore(t)
	calls := 0
	a, st, srv := jobAgent(t, core, echoRegistry(&calls))
	defer srv.Close()
	core.queue(job("01JOBAAAAAAAAAAAAAAAAAAAAA", "test.echo", `{"hello":"pod"}`), nil)

	if _, err := a.PollOnce(context.Background(), st, core.signKey.Public().(ed25519.PublicKey)); err != nil {
		t.Fatal(err)
	}
	res := core.results["01JOBAAAAAAAAAAAAAAAAAAAAA"]
	if res.Status != "succeeded" || res.Result["hello"] != "pod" || calls != 1 || len(core.events) == 0 {
		t.Fatalf("res %+v calls %d events %d", res, calls, len(core.events))
	}
	for i, ev := range core.events {
		if ev.Sequence != i+1 {
			t.Fatalf("event sequence %d at %d", ev.Sequence, i)
		}
	}
}

func TestForgedJobIsNeverRun(t *testing.T) {
	core := newJobCore(t)
	calls := 0
	a, st, srv := jobAgent(t, core, echoRegistry(&calls))
	defer srv.Close()
	_, forger, _ := ed25519.GenerateKey(rand.Reader)
	core.queue(job("01JOBBBBBBBBBBBBBBBBBBBBBB", "test.echo", `{}`), forger)

	_, err := a.PollOnce(context.Background(), st, core.signKey.Public().(ed25519.PublicKey))
	if err == nil || calls != 0 || len(core.results) != 0 {
		t.Fatalf("forged job ran: err %v calls %d results %v", err, calls, core.results)
	}
}

func TestJobsForOtherPodsOrUnknownOpsFail(t *testing.T) {
	core := newJobCore(t)
	calls := 0
	a, st, srv := jobAgent(t, core, echoRegistry(&calls))
	defer srv.Close()
	pub := core.signKey.Public().(ed25519.PublicKey)

	other := job("01JOBCCCCCCCCCCCCCCCCCCCCC", "test.echo", `{}`)
	other["pod_id"] = 7
	core.queue(other, nil)
	_, _ = a.PollOnce(context.Background(), st, pub)
	core.queue(job("01JOBDDDDDDDDDDDDDDDDDDDDD", "shell.exec", `{"cmd":"id"}`), nil)
	_, _ = a.PollOnce(context.Background(), st, pub)

	if calls != 0 || core.results["01JOBCCCCCCCCCCCCCCCCCCCCC"].Status != "failed" || core.results["01JOBDDDDDDDDDDDDDDDDDDDDD"].Status != "failed" {
		t.Fatalf("calls %d results %+v", calls, core.results)
	}
}

func TestRetriedJobReturnsCachedResult(t *testing.T) {
	core := newJobCore(t)
	calls := 0
	a, st, srv := jobAgent(t, core, echoRegistry(&calls))
	defer srv.Close()
	pub := core.signKey.Public().(ed25519.PublicKey)
	j := job("01JOBEEEEEEEEEEEEEEEEEEEEE", "test.echo", `{"n":1}`)

	core.queue(j, nil)
	_, _ = a.PollOnce(context.Background(), st, pub)
	j["attempt"] = 2
	core.queue(j, nil)
	_, _ = a.PollOnce(context.Background(), st, pub)

	if calls != 1 || core.results["01JOBEEEEEEEEEEEEEEEEEEEEE"].Status != "succeeded" {
		t.Fatalf("calls %d", calls)
	}
}

func TestCancelFromCoreStopsTheJob(t *testing.T) {
	core := newJobCore(t)
	core.cancel = true
	registry := ops.Registry{"test.wait@1": func(ctx context.Context, _ json.RawMessage, r ops.Reporter) (map[string]any, error) {
		r.Progress("waiting", 10)
		<-ctx.Done()
		return nil, errors.New("stopped")
	}}
	a, st, srv := jobAgent(t, core, registry)
	defer srv.Close()
	core.queue(job("01JOBFFFFFFFFFFFFFFFFFFFFF", "test.wait", `{}`), nil)

	_, _ = a.PollOnce(context.Background(), st, core.signKey.Public().(ed25519.PublicKey))
	if got := core.results["01JOBFFFFFFFFFFFFFFFFFFFFF"].Status; got != "cancelled" {
		t.Fatalf("status %q", got)
	}
}

func TestAFailedJobStillReportsWhatTheOperationLeftBehind(t *testing.T) {
	core := newJobCore(t)
	reg := ops.Registry{"test.rollback@1": func(context.Context, json.RawMessage, ops.Reporter) (map[string]any, error) {
		return map[string]any{"outcome": "rolled_back"}, errors.New("rolled back")
	}}
	a, st, srv := jobAgent(t, core, reg)
	defer srv.Close()
	core.queue(job("01JOBRRRRRRRRRRRRRRRRRRRRR", "test.rollback", `{}`), nil)
	if _, err := a.PollOnce(context.Background(), st, core.signKey.Public().(ed25519.PublicKey)); err != nil {
		t.Fatal(err)
	}
	res := core.results["01JOBRRRRRRRRRRRRRRRRRRRRR"]
	if res.Status != "failed" || res.Error != "rolled back" || res.Result["outcome"] != "rolled_back" {
		t.Fatalf("res %+v", res)
	}
}

func TestALongErrorIsShortenedToWhatCoreAccepts(t *testing.T) {
	core := newJobCore(t)
	a, st, srv := jobAgent(t, core, ops.Registry{"test.fail@1": func(context.Context, json.RawMessage, ops.Reporter) (map[string]any, error) {
		return nil, errors.New("db restore: " + strings.Repeat("é", 9000) + " the reason")
	}})
	defer srv.Close()
	core.queue(job("j1", "test.fail", `{}`), nil)
	if _, err := a.PollOnce(context.Background(), st, core.signKey.Public().(ed25519.PublicKey)); err != nil {
		t.Fatal(err)
	}
	got := core.results["j1"].Error
	if n := len([]rune(got)); n != maxErrorLength || !strings.HasPrefix(got, "db restore: ") || !strings.HasSuffix(got, " the reason") {
		t.Fatalf("got %d characters: %.40s…", n, got)
	}
}

func TestLongStepKeepsReportingToCore(t *testing.T) {
	core := newJobCore(t)
	reported := func() int {
		core.mu.Lock()
		defer core.mu.Unlock()
		return len(core.events)
	}
	registry := ops.Registry{"test.slow@1": func(ctx context.Context, _ json.RawMessage, r ops.Reporter) (map[string]any, error) {
		r.Progress("restore files", 80)
		start := reported()
		for reported() < start+3 {
			select {
			case <-ctx.Done():
				return nil, errors.New("nothing was reported during the step")
			case <-time.After(time.Millisecond):
			}
		}
		return map[string]any{}, nil
	}}
	a, st, srv := jobAgent(t, core, registry)
	defer srv.Close()
	a.JobKeepAlive = 5 * time.Millisecond
	slow := job("01JOBSLOWAAAAAAAAAAAAAAAAA", "test.slow", `{}`)
	slow["timeout_seconds"] = 5
	core.queue(slow, nil)

	if _, err := a.PollOnce(context.Background(), st, core.signKey.Public().(ed25519.PublicKey)); err != nil {
		t.Fatal(err)
	}
	if res := core.results["01JOBSLOWAAAAAAAAAAAAAAAAA"]; res.Status != "succeeded" {
		t.Fatalf("res %+v", res)
	}
	for i, ev := range core.events {
		if ev.Sequence != i+1 {
			t.Fatalf("event sequence %d at %d", ev.Sequence, i)
		}
	}
	if last := core.events[len(core.events)-1]; last.Step != "restore files" || last.Progress == nil || *last.Progress != 80 {
		t.Fatalf("keep-alive lost the step: %+v", last)
	}
	count := reported()
	time.Sleep(20 * time.Millisecond)
	if reported() != count {
		t.Fatal("still reporting after the job finished")
	}
}

func TestCancelReachesAJobInTheMiddleOfAStep(t *testing.T) {
	core := newJobCore(t)
	registry := ops.Registry{"test.stuck@1": func(ctx context.Context, _ json.RawMessage, r ops.Reporter) (map[string]any, error) {
		r.Progress("restore files", 80)
		core.mu.Lock()
		core.cancel = true
		core.mu.Unlock()
		<-ctx.Done()
		return nil, ctx.Err()
	}}
	a, st, srv := jobAgent(t, core, registry)
	defer srv.Close()
	a.JobKeepAlive = 5 * time.Millisecond
	stuck := job("01JOBSTUCKAAAAAAAAAAAAAAAA", "test.stuck", `{}`)
	stuck["timeout_seconds"] = 5
	core.queue(stuck, nil)

	_, _ = a.PollOnce(context.Background(), st, core.signKey.Public().(ed25519.PublicKey))
	if res := core.results["01JOBSTUCKAAAAAAAAAAAAAAAA"]; res.Status != "cancelled" {
		t.Fatalf("res %+v", res)
	}
}
