package ops

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// sizedDocker answers like MariaDB and Valkey: the pool moves to what was asked unless stuckAt is set.
type sizedDocker struct {
	*scriptDocker
	pool, stuckAt string
	cacheReply    string
	files         map[string]string
}

func (s *sizedDocker) Exec(ctx context.Context, stdin []byte, args ...string) (ExecResult, error) {
	res, err := s.scriptDocker.Exec(ctx, stdin, args...)
	joined := strings.Join(args, " ")
	switch {
	case strings.Contains(joined, "exec mariadb -h"):
		if v, ok := strings.CutPrefix(string(stdin), "SET GLOBAL innodb_buffer_pool_size="); ok && s.stuckAt == "" {
			s.pool, _, _ = strings.Cut(v, ";")
		}
		if s.stuckAt != "" {
			s.pool = s.stuckAt
		}
		return ExecResult{Stdout: []byte(s.pool + "\n")}, nil
	case strings.Contains(joined, "CONFIG SET"):
		return ExecResult{Stdout: []byte(s.cacheReply + "\n")}, nil
	case strings.Contains(joined, "umask 022"):
		s.files[args[len(args)-1]] = string(stdin)
	}
	return res, err
}

func size(t *testing.T, stuckAt, cacheReply, params string) (*sizedDocker, map[string]any, error) {
	t.Helper()
	interval, timeout := PollInterval, BufferPoolTimeout
	PollInterval, BufferPoolTimeout = 0, 5*time.Millisecond
	t.Cleanup(func() { PollInterval, BufferPoolTimeout = interval, timeout })
	d := &sizedDocker{scriptDocker: newScript(), stuckAt: stuckAt, cacheReply: cacheReply, files: map[string]string{}}
	d.labels["lifna-acme-db"] = `{"lifna.site":"acme","lifna.role":"mariadb"}`
	d.labels["lifna-acme-redis"] = `{"lifna.site":"acme"}`
	d.labels["lifna-atlas-db"] = `{"lifna.site":"other"}`
	res, err := Default(d)[ResourcesCapability](context.Background(), json.RawMessage(params), &nopReporter{})
	return d, res, err
}

const bothSizes = `{"site":"acme","database":{"container":"lifna-acme-db","buffer_pool_mb":1024,"cpu_shares":2048},"cache":{"container":"lifna-acme-redis","max_memory_mb":512}}`

func TestResourcesAreSetInPlaceAndKeptForARestart(t *testing.T) {
	d, res, err := size(t, "", "OK", bothSizes)
	if err != nil || res["database_running"] != true || res["cache_running"] != true {
		t.Fatalf("%v %v", res, err)
	}
	if d.pool != "1073741824" || !d.called("update --cpu-shares 2048 lifna-acme-db") {
		t.Fatalf("pool %s calls %v", d.pool, d.calls)
	}
	if d.files[mariadbSizeFile] != "[mariadbd]\ninnodb_buffer_pool_size=1024M\n" || d.files[cacheSizeFile] != "maxmemory 512mb\nmaxmemory-policy volatile-lfu\n" {
		t.Fatalf("files %v", d.files)
	}
	for _, verb := range []string{"stop", "restart", "rm", "run"} {
		if d.called(verb) {
			t.Fatalf("calls %v", d.calls)
		}
	}
}

func TestResourcesFailOnlyWhenMemoryDoesNotComeBack(t *testing.T) {
	if _, _, err := size(t, "2147483648", "OK", bothSizes); err == nil || !strings.Contains(err.Error(), "still holds 2048 MB") {
		t.Fatalf("still too big: %v", err)
	}
	// An older MariaDB that can't grow while it runs takes the size from its file later.
	if _, _, err := size(t, "134217728", "OK", bothSizes); err != nil {
		t.Fatalf("too small: %v", err)
	}
	if _, _, err := size(t, "", "NOAUTH Authentication required.", bothSizes); err == nil || !strings.Contains(err.Error(), "NOAUTH") {
		t.Fatalf("cache refused: %v", err)
	}
}

func TestResourcesSkipWhatIsNotThere(t *testing.T) {
	d, res, err := size(t, "", "OK", strings.ReplaceAll(bothSizes, "acme", "gone"))
	if err != nil || res["database_running"] != false || res["cache_running"] != false || d.called("update") {
		t.Fatalf("%v %v %v", res, err, d.calls)
	}
}

func TestResourcesRefuseBadRequests(t *testing.T) {
	for _, params := range []string{
		`{"site":"acme"}`,
		strings.ReplaceAll(bothSizes, "acme", "atlas"),
		strings.Replace(bothSizes, "lifna-acme-db", "lifna-atlas-db", 1),
		strings.Replace(bothSizes, "lifna-acme-redis", "lifna-acme-main", 1),
		strings.Replace(bothSizes, "1024", "16", 1),
		strings.Replace(bothSizes, "2048", "99999", 1),
		strings.Replace(bothSizes, "512", "1", 1),
	} {
		if d, _, err := size(t, "", "OK", params); err == nil || d.called("update") || len(d.files) > 0 {
			t.Fatalf("%s: err %v calls %v", params, err, d.calls)
		}
	}
}

func TestNewCacheSidecarStartsWithItsLimit(t *testing.T) {
	d := newScript()
	spec := &envSpec{Site: "acme", Network: "lifna-acme-net", Redis: &redisSpec{Container: "lifna-acme-redis", Image: "valkey/valkey:9-alpine", Password: "0123456789abcdef", MaxMemoryMB: 256}}
	if err := ensureRedis(context.Background(), d, spec, &nopReporter{}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(d.envFile, "LIFNA_REDIS_MAX_MB=256\n") {
		t.Fatalf("env file %q", d.envFile)
	}
}
