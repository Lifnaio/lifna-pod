//go:build integration

package ops

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

func TestIntegrationSiteResources(t *testing.T) {
	if os.Getenv("LIFNA_DOCKER_INTEGRATION") != "1" {
		t.Skip("set LIFNA_DOCKER_INTEGRATION=1 to run against the local Docker daemon")
	}
	PollInterval = 500 * time.Millisecond
	ctx := context.Background()
	d := CLI{Binary: "docker"}
	cleanup := func() {
		_, _ = d.Run(ctx, "rm", "-f", "lifna-it-redis", "lifna-it-db")
		_, _ = d.Run(ctx, "volume", "rm", "lifna-it-db-1-data")
		_, _ = d.Run(ctx, "network", "rm", "lifna-it-net")
	}
	cleanup()
	defer cleanup()
	reg, r := Default(d), &nopReporter{}
	if _, err := reg["database.ensure@1"](ctx, databaseParams(func(p map[string]any) {
		p["site"], p["container"], p["volume"], p["wait_seconds"] = "it", "lifna-it-db", "lifna-it-db-1-data", 120
	}), r); err != nil {
		t.Fatal(err)
	}
	spec := realRedisSpec(t, "valkey/valkey:9-alpine")
	spec.Redis.MaxMemoryMB = 128
	if err := ensureRedis(ctx, d, spec, r); err != nil {
		t.Fatal(err)
	}
	cache := func() string {
		out, err := d.Run(ctx, "exec", "lifna-it-redis", "sh", "-c", `REDISCLI_AUTH="$LIFNA_REDIS_PASSWORD" valkey-cli CONFIG GET 'maxmemory*'`)
		if err != nil {
			t.Fatal(err)
		}
		return strings.Join(strings.Fields(string(out)), " ")
	}
	if got := cache(); !strings.Contains(got, "maxmemory 134217728") || !strings.Contains(got, "volatile-lfu") {
		t.Fatalf("first start: %s", got)
	}

	started := func() string {
		out, _ := d.Run(ctx, "inspect", "--format", "{{.State.StartedAt}}", "lifna-it-db", "lifna-it-redis")
		return string(out)
	}
	before := started()
	for _, mb := range []int{1024, 256} {
		params := fmt.Sprintf(`{"site":"it","database":{"container":"lifna-it-db","buffer_pool_mb":%d,"cpu_shares":2048},"cache":{"container":"lifna-it-redis","max_memory_mb":%d}}`, mb, mb)
		if _, err := reg[ResourcesCapability](ctx, json.RawMessage(params), r); err != nil {
			t.Fatal(err)
		}
		if n, err := queryNumber(ctx, d, "lifna-it-db", "SELECT @@GLOBAL.innodb_buffer_pool_size;"); err != nil || n != int64(mb)<<20 {
			t.Fatalf("pool %d %v", n, err)
		}
		if got := cache(); !strings.Contains(got, fmt.Sprintf("maxmemory %d", mb<<20)) {
			t.Fatalf("cache: %s", got)
		}
	}
	if started() != before {
		t.Fatal("a container restarted")
	}

	if _, err := d.Run(ctx, "restart", "lifna-it-db", "lifna-it-redis"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(8 * time.Second)
	if n, err := queryNumber(ctx, d, "lifna-it-db", "SELECT @@GLOBAL.innodb_buffer_pool_size;"); err != nil || n != 256<<20 {
		t.Fatalf("after a restart: pool %d %v", n, err)
	}
	if got := cache(); !strings.Contains(got, "maxmemory 268435456") || !strings.Contains(got, "volatile-lfu") {
		t.Fatalf("after a restart: %s", got)
	}
	if shares, _ := d.Run(ctx, "inspect", "--format", "{{.HostConfig.CpuShares}}", "lifna-it-db"); strings.TrimSpace(string(shares)) != "2048" {
		t.Fatalf("cpu shares %s", shares)
	}
}
