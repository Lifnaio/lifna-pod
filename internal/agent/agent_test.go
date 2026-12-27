package agent

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lifnaio/lifna-pod/internal/facts"
	"github.com/lifnaio/lifna-pod/internal/protocol"
	"github.com/lifnaio/lifna-pod/internal/state"
	"github.com/lifnaio/lifna-pod/internal/upgrade"
)

func testAgent(t *testing.T) *Agent {
	a := New(state.Store{Dir: t.TempDir()})
	a.Facts = facts.Collector{ProcDir: t.TempDir(), DiskPath: t.TempDir()}
	a.Services = nil
	return a
}

// fakeCore enrols one Pod and then verifies heartbeats exactly as Core does.
type fakeCore struct {
	t         *testing.T
	publicKey ed25519.PublicKey
	beats     int
	revoked   bool
}

func (f *fakeCore) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	switch r.URL.Path {
	case "/api/pod/v1/enrol":
		var req protocol.EnrolRequest
		_ = json.Unmarshal(body, &req)
		if req.Token != "lpe_good" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"Enrolment token is invalid, used or expired."}`))
			return
		}
		raw, _ := base64.StdEncoding.DecodeString(req.PublicKey)
		f.publicKey = raw
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"server_id":42,"server_slug":"pod-1","protocol_version":"1.0","heartbeat_interval_seconds":30}`))
	case "/api/pod/v1/heartbeat":
		sig, _ := base64.StdEncoding.DecodeString(r.Header.Get("X-Lifna-Signature"))
		msg := protocol.Canonical(r.Method, r.URL.RequestURI(), r.Header.Get("X-Lifna-Timestamp"), r.Header.Get("X-Lifna-Nonce"), body)
		if f.revoked || r.Header.Get("X-Lifna-Pod") != "42" || !ed25519.Verify(f.publicKey, []byte(msg), sig) {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"Unknown or revoked Pod."}`))
			return
		}
		f.beats++
		_, _ = w.Write([]byte(`{"status":"ok","heartbeat_interval_seconds":15}`))
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func TestEnrolThenSignedHeartbeat(t *testing.T) {
	core := &fakeCore{t: t}
	srv := httptest.NewServer(core)
	defer srv.Close()
	a := testAgent(t)

	st, err := a.Enrol(context.Background(), srv.URL, "lpe_good")
	if err != nil {
		t.Fatal(err)
	}
	if st.ServerID != 42 || st.ServerSlug != "pod-1" {
		t.Fatalf("state %+v", st)
	}
	next, err := a.Heartbeat(context.Background(), st)
	if err != nil {
		t.Fatal(err)
	}
	if next != 15*time.Second || core.beats != 1 {
		t.Fatalf("next %v beats %d", next, core.beats)
	}
}

func TestBadTokenAndRevocationSurfaceAsErrors(t *testing.T) {
	core := &fakeCore{t: t}
	srv := httptest.NewServer(core)
	defer srv.Close()
	a := testAgent(t)

	if _, err := a.Enrol(context.Background(), srv.URL, "lpe_bad"); err == nil {
		t.Fatal("expected enrolment to fail")
	}
	st, err := a.Enrol(context.Background(), srv.URL, "lpe_good")
	if err != nil {
		t.Fatal(err)
	}
	core.revoked = true
	if _, err := a.Heartbeat(context.Background(), st); !errors.Is(err, ErrRejected) {
		t.Fatalf("expected rejection, got %v", err)
	}
}

func TestRunStopsWhenDisconnected(t *testing.T) {
	core := &fakeCore{t: t}
	srv := httptest.NewServer(core)
	defer srv.Close()
	a := testAgent(t)
	if _, err := a.Enrol(context.Background(), srv.URL, "lpe_good"); err != nil {
		t.Fatal(err)
	}
	_ = a.Store.SetDisconnected(true)

	if err := a.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if core.beats != 0 {
		t.Fatal("disconnected pod sent a heartbeat")
	}
}

func TestCoreURLMustBeHTTPS(t *testing.T) {
	for raw, ok := range map[string]bool{
		"https://app.lifna.io":  true,
		"http://127.0.0.1:8000": true,
		"http://app.lifna.io":   false,
		"ftp://app.lifna.io":    false,
		"not a url":             false,
	} {
		if _, err := ValidateCoreURL(raw); (err == nil) != ok {
			t.Errorf("%s: ok=%v err=%v", raw, ok, err)
		}
	}
}

func TestBackoffIsCapped(t *testing.T) {
	if got := backoff(30*time.Second, 0); got != 30*time.Second {
		t.Fatal(got)
	}
	if got := backoff(30*time.Second, 20); got != 10*time.Minute {
		t.Fatal(got)
	}
}

func TestRunMarksTheVersionHealthyAfterItsFirstCheckIn(t *testing.T) {
	core := &fakeCore{t: t}
	srv := httptest.NewServer(core)
	defer srv.Close()
	a := testAgent(t)
	if _, err := a.Enrol(context.Background(), srv.URL, "lpe_good"); err != nil {
		t.Fatal(err)
	}
	_ = os.MkdirAll(upgrade.Dir(a.Store.Dir), 0o700)

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	_ = a.Run(ctx)

	raw, err := os.ReadFile(filepath.Join(upgrade.Dir(a.Store.Dir), "healthy"))
	if err != nil || strings.TrimSpace(string(raw)) != upgrade.Bare(Version) {
		t.Fatalf("healthy marker %q %v", raw, err)
	}
}
