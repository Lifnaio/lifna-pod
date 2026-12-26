//go:build integration

package ops

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

func realRedisSpec(t *testing.T, image string) *envSpec {
	t.Helper()
	return &envSpec{Site: "it", Network: "lifna-it-net", Redis: &redisSpec{Container: "lifna-it-redis", Image: image, Password: "0123456789abcdef0123"}}
}

func realLabels(t *testing.T, d CLI, name string) map[string]string {
	t.Helper()
	l, _, err := inspectLabels(context.Background(), d, name)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func TestIntegrationCacheSidecarRedisToValkey(t *testing.T) {
	if os.Getenv("LIFNA_DOCKER_INTEGRATION") != "1" {
		t.Skip("set LIFNA_DOCKER_INTEGRATION=1 to run against the local Docker daemon")
	}
	PollInterval = 200 * time.Millisecond
	ctx := context.Background()
	d := CLI{Binary: "docker"}
	cleanup := func() {
		_, _ = d.Run(ctx, "rm", "-f", "lifna-it-redis", "lifna-it-redis--prev")
		_, _ = d.Run(ctx, "network", "rm", "lifna-it-net")
	}
	cleanup()
	defer cleanup()
	if err := ensureNetwork(ctx, d, "lifna-it-net"); err != nil {
		t.Fatal(err)
	}
	r := &nopReporter{}

	if err := ensureRedis(ctx, d, realRedisSpec(t, "redis:7-alpine"), r); err != nil {
		t.Fatal(err)
	}
	if err := ensureRedis(ctx, d, realRedisSpec(t, "valkey/valkey:9-alpine"), r); err != nil {
		t.Fatal(err)
	}
	if got := realLabels(t, d, "lifna-it-redis")["lifna.redis_image"]; got != "valkey/valkey:9-alpine" {
		t.Fatalf("image label %q", got)
	}
	out, err := d.Run(ctx, "exec", "lifna-it-redis", "sh", "-c", `REDISCLI_AUTH="$LIFNA_REDIS_PASSWORD" valkey-cli INFO server | grep -E "^(valkey_version|redis_version):"`)
	if err != nil || !strings.Contains(string(out), "valkey_version:9.") {
		t.Fatalf("valkey info %s %v", out, err)
	}
	if _, exists, _ := inspectLabels(ctx, d, "lifna-it-redis--prev"); exists {
		t.Fatal("previous sidecar left behind")
	}

	// An image that cannot be pulled leaves the working sidecar alone.
	if err := ensureRedis(ctx, d, realRedisSpec(t, "ghcr.io/lifnaio/does-not-exist:1"), r); err != nil {
		t.Fatal(err)
	}
	if got := realLabels(t, d, "lifna-it-redis")["lifna.redis_image"]; got != "valkey/valkey:9-alpine" {
		t.Fatalf("sidecar changed despite the failed pull: %q", got)
	}

	// An image that starts but never serves (busybox has no server) is rolled back.
	if _, err := d.Run(ctx, "pull", "-q", "busybox:1.37"); err != nil {
		t.Skip("busybox unavailable")
	}
	RedisHealthTimeout = 3 * time.Second
	defer func() { RedisHealthTimeout = 30 * time.Second }()
	err = ensureRedis(ctx, d, realRedisSpec(t, "busybox:1.37"), r)
	if err == nil || !strings.Contains(err.Error(), "rolled back") {
		t.Fatalf("err %v", err)
	}
	if got := realLabels(t, d, "lifna-it-redis")["lifna.redis_image"]; got != "valkey/valkey:9-alpine" {
		t.Fatalf("rollback restored %q", got)
	}
	state, _ := d.Run(ctx, "inspect", "--format", "{{.State.Running}}", "lifna-it-redis")
	if strings.TrimSpace(string(state)) != "true" {
		t.Fatalf("restored sidecar not running: %s", state)
	}
	b, _ := json.Marshal(r.logs)
	t.Logf("logs: %s", b)
}
