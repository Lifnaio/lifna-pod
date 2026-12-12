package protocol

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"regexp"
	"testing"
)

// Vector produced by Core's PodRequestVerifier::canonical and libsodium with a seed of 32 0x07 bytes.
const (
	vectorMessage = "lifna-pod-v1\nPOST\n/api/pod/v1/heartbeat\n1765550000\nabcdefghijklmnop0123456789_-ABCD\nb4a8a288ad9c941562906477e14a19b3061dbf3a87c69db093d942df365b208b"
	vectorPublic  = "6kpsY+KcUgq+9VB7Ey7F+ZVHdq6+vnuSQh7qaRRG0iw="
	vectorSig     = "udS3mobTDnNb8AaNZzrbTo0U1XouOFWCmg0bkU3+vVmbviA1mow2KPO22EVavOWlo0xTGn8Qq+dee6x8+HkfBA=="
)

func vectorKey() ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32))
}

func TestCanonicalMatchesCore(t *testing.T) {
	got := Canonical("post", "/api/pod/v1/heartbeat", "1765550000", "abcdefghijklmnop0123456789_-ABCD", []byte(`{"pod_version":"0.1.0"}`))
	if got != vectorMessage {
		t.Fatalf("canonical mismatch:\n got %q\nwant %q", got, vectorMessage)
	}
}

func TestSignMatchesCore(t *testing.T) {
	key := vectorKey()
	if pub := base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey)); pub != vectorPublic {
		t.Fatalf("public key mismatch: %s", pub)
	}
	got := Sign(key, "POST", "/api/pod/v1/heartbeat", "1765550000", "abcdefghijklmnop0123456789_-ABCD", []byte(`{"pod_version":"0.1.0"}`))
	if got != vectorSig {
		t.Fatalf("signature mismatch: %s", got)
	}
}

func TestNonceShape(t *testing.T) {
	re := regexp.MustCompile(`^[A-Za-z0-9_-]{16,64}$`)
	a, _ := NewNonce()
	b, _ := NewNonce()
	if !re.MatchString(a) || a == b {
		t.Fatalf("bad nonces %q %q", a, b)
	}
}
