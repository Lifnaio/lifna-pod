// Package protocol implements the wire format of Lifna Pod protocol v1:
// Ed25519 request signing and the enrolment and heartbeat payloads.
package protocol

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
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
}

// HeartbeatResponse is Core's answer to a heartbeat.
type HeartbeatResponse struct {
	Status                   string `json:"status"`
	HeartbeatIntervalSeconds int    `json:"heartbeat_interval_seconds"`
}
