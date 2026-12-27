// Package protocol implements the wire format of Lifna Pod protocol v1:
// Ed25519 request signing and the enrolment and heartbeat payloads.
package protocol

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// Version is the protocol version this agent speaks.
const Version = "1.0"

// SupportedVersions lists every protocol version the agent can talk, newest first.
var SupportedVersions = []string{Version}

// Canonical builds the exact string Core verifies (see PodRequestVerifier::canonical in Core).
func Canonical(method, uri, timestamp, nonce string, body []byte) string {
	sum := sha256.Sum256(body)
	return strings.Join([]string{
		"lifna-pod-v1",
		strings.ToUpper(method),
		uri,
		timestamp,
		nonce,
		hex.EncodeToString(sum[:]),
	}, "\n")
}

// Sign returns the base64 Ed25519 signature over the canonical request.
func Sign(key ed25519.PrivateKey, method, uri, timestamp, nonce string, body []byte) string {
	sig := ed25519.Sign(key, []byte(Canonical(method, uri, timestamp, nonce, body)))
	return base64.StdEncoding.EncodeToString(sig)
}

// NewNonce returns 32 URL-safe random characters, matching Core's [A-Za-z0-9_-]{16,64}.
func NewNonce() (string, error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// Capacity is what a Pod reports about its host. Core uses it for display and placement only.
type Capacity struct {
	CPUCores        int     `json:"cpu_cores"`
	Load1m          float64 `json:"load_1m"`
	MemoryBytes     uint64  `json:"memory_bytes"`
	MemoryUsedBytes uint64  `json:"memory_used_bytes"`
	DiskBytes       uint64  `json:"disk_bytes"`
	DiskUsedBytes   uint64  `json:"disk_used_bytes"`
	Containers      int     `json:"containers"`
}

// Report is the body of a heartbeat.
type Report struct {
	PodVersion   string   `json:"pod_version"`
	Capabilities []string `json:"capabilities"`
	Capacity     Capacity `json:"capacity"`
	// RebootRequired means an installed security update waits for the nightly restart.
	RebootRequired bool           `json:"reboot_required"`
	AgentUpgrade   *UpgradeStatus `json:"agent_upgrade,omitempty"`
	// Services is each Lifna container's use, sent with one heartbeat every five minutes.
	Services []ServiceUsage `json:"services,omitempty"`
}

// ServiceUsage is what one container used since the previous reading.
type ServiceUsage struct {
	Container string `json:"container"`
	// CPUPercent is the average since the last reading, where 100 is one full core.
	CPUPercent  float64 `json:"cpu_percent"`
	MemoryBytes uint64  `json:"memory_bytes"`
	// MemoryLimitBytes is 0 for a container without a cap.
	MemoryLimitBytes uint64 `json:"memory_limit_bytes"`
}

// UpgradeStatus is the outcome of the Pod's last self-upgrade: succeeded, failed or rolled_back.
type UpgradeStatus struct {
	Version    string `json:"version"`
	From       string `json:"from,omitempty"`
	Status     string `json:"status"`
	Error      string `json:"error,omitempty"`
	FinishedAt int64  `json:"finished_at"`
}

// EnrolRequest is the body of POST /api/pod/v1/enrol.
type EnrolRequest struct {
	Token            string   `json:"token"`
	PublicKey        string   `json:"public_key"`
	ProtocolVersions []string `json:"protocol_versions"`
	Report
}

// EnrolResponse is Core's answer to a successful enrolment.
type EnrolResponse struct {
	ServerID                 int64  `json:"server_id"`
	ServerSlug               string `json:"server_slug"`
	ProtocolVersion          string `json:"protocol_version"`
	HeartbeatIntervalSeconds int    `json:"heartbeat_interval_seconds"`
	JobSigningPublicKey      string `json:"job_signing_public_key"`
	JobSigningKeyID          string `json:"job_signing_key_id"`
}

// HeartbeatResponse is Core's answer to a heartbeat.
type HeartbeatResponse struct {
	Status                   string `json:"status"`
	HeartbeatIntervalSeconds int    `json:"heartbeat_interval_seconds"`
}

// Lease is Core's answer to POST /api/pod/v1/jobs/lease. Job is nil when there is no work.
type Lease struct {
	Job         *SignedJob `json:"job"`
	PollSeconds int        `json:"poll_seconds"`
}

// SignedJob carries the envelope as the exact bytes Core signed, so nothing is re-serialised before verifying.
type SignedJob struct {
	Envelope     string `json:"envelope"`
	Signature    string `json:"signature"`
	KeyID        string `json:"key_id"`
	LeaseSeconds int    `json:"lease_seconds"`
}

// Job is a verified envelope.
type Job struct {
	JobID            string          `json:"job_id"`
	PodID            int64           `json:"pod_id"`
	Operation        string          `json:"operation"`
	OperationVersion int             `json:"operation_version"`
	EnvironmentID    *int64          `json:"environment_id"`
	Params           json.RawMessage `json:"params"`
	IdempotencyKey   string          `json:"idempotency_key"`
	Attempt          int             `json:"attempt"`
	TimeoutSeconds   int             `json:"timeout_seconds"`
	IssuedAt         int64           `json:"issued_at"`
	ExpiresAt        int64           `json:"expires_at"`
}

// VerifyJob checks Core's signature over the envelope and decodes it.
func VerifyJob(pub ed25519.PublicKey, signed SignedJob) (Job, error) {
	var job Job
	sig, err := base64.StdEncoding.DecodeString(signed.Signature)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return job, errors.New("job signature or pinned key is malformed")
	}
	if !ed25519.Verify(pub, []byte("lifna-job-v1\n"+signed.Envelope), sig) {
		return job, errors.New("job signature does not match Core's pinned key")
	}
	if err := json.Unmarshal([]byte(signed.Envelope), &job); err != nil {
		return job, fmt.Errorf("job envelope: %w", err)
	}
	return job, nil
}

// LogLine is one structured log entry sent with a job event.
type LogLine struct {
	Level   string `json:"level"`
	Step    string `json:"step,omitempty"`
	Message string `json:"message"`
}

// JobEvent reports progress; Core answers whether the job should be cancelled.
type JobEvent struct {
	Sequence int       `json:"sequence"`
	Progress *int      `json:"progress,omitempty"`
	Step     string    `json:"step,omitempty"`
	Logs     []LogLine `json:"logs"`
}

// JobEventResponse is Core's answer to a job event.
type JobEventResponse struct {
	Cancel bool `json:"cancel"`
}

// JobResult finishes a job.
type JobResult struct {
	Status string         `json:"status"`
	Result map[string]any `json:"result,omitempty"`
	Error  string         `json:"error,omitempty"`
}
