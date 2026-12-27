package facts

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeCgroup(t *testing.T, dir, cpu, memory, cache, limit string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"cpu.stat":       "usage_usec " + cpu + "\nuser_usec 1\n",
		"memory.current": memory + "\n",
		"memory.stat":    "anon 5\ninactive_file " + cache + "\n",
		"memory.max":     limit + "\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func fakeDocker(t *testing.T, path string, lines ...string) {
	t.Helper()
	if err := os.WriteFile(path, []byte("#!/bin/sh\ncat <<'END'\n"+strings.Join(lines, "\n")+"\nEND\n"), 0o755); err != nil {
		t.Fatal(err)
	}
}

func TestServiceSamplerAveragesCPUBetweenReadings(t *testing.T) {
	root, docker := t.TempDir(), filepath.Join(t.TempDir(), "docker")
	web, db := filepath.Join(root, "system.slice", "docker-aaa.scope"), filepath.Join(root, "docker", "bbb")
	writeCgroup(t, web, "1000000", "3000", "1000", "8000")
	writeCgroup(t, db, "90000000", "500", "0", "max")
	fakeDocker(t, docker, "aaa lifna-acme-main", "bbb lifna-acme-db", "ccc lifna-acme-gone")

	now := time.Unix(1_800_000_000, 0)
	s := &ServiceSampler{CgroupDir: root, Docker: docker, Every: 5 * time.Minute, Now: func() time.Time { return now }}
	if got := s.Sample(context.Background()); got != nil {
		t.Fatalf("the first reading has no CPU to report, got %+v", got)
	}
	now = now.Add(time.Minute)
	if got := s.Sample(context.Background()); got != nil {
		t.Fatalf("reported too soon: %+v", got)
	}

	now = now.Add(4 * time.Minute)
	writeCgroup(t, web, "151000000", "3000", "1000", "8000") // 150 s of CPU in 300 s
	writeCgroup(t, db, "3000000", "500", "0", "max")         // restarted: its counter began again
	got := s.Sample(context.Background())
	if len(got) != 2 {
		t.Fatalf("got %+v", got)
	}
	if got[0].Container != "lifna-acme-main" || got[0].CPUPercent != 50 || got[0].MemoryBytes != 2000 || got[0].MemoryLimitBytes != 8000 {
		t.Fatalf("web %+v", got[0])
	}
	if got[1].Container != "lifna-acme-db" || got[1].CPUPercent != 1 || got[1].MemoryBytes != 500 || got[1].MemoryLimitBytes != 0 {
		t.Fatalf("db %+v", got[1])
	}
}

func TestServiceSamplerSurvivesAMissingDocker(t *testing.T) {
	s := &ServiceSampler{CgroupDir: t.TempDir(), Docker: "/nonexistent/docker", Every: time.Minute, Now: time.Now}
	if got := s.Sample(context.Background()); got != nil {
		t.Fatalf("got %+v", got)
	}
}
