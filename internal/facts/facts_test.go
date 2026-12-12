package facts

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParsers(t *testing.T) {
	if got := parseLoad(strings.NewReader("0.42 0.30 0.10 1/200 1234\n")); got != 0.42 {
		t.Fatalf("load %v", got)
	}
	total, used := parseMeminfo(strings.NewReader("MemTotal:  8000 kB\nMemFree: 100 kB\nMemAvailable: 6000 kB\n"))
	if total != 8000*1024 || used != 2000*1024 {
		t.Fatalf("mem %d %d", total, used)
	}
}

func TestCapacityFromFakeProc(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "loadavg"), []byte("1.50 1 1 1/1 1\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "meminfo"), []byte("MemTotal: 1024 kB\nMemAvailable: 512 kB\n"), 0o644)
	c := Collector{ProcDir: dir, DiskPath: dir}
	got := c.Capacity(context.Background())
	if got.CPUCores < 1 || got.Load1m != 1.5 || got.MemoryBytes != 1024*1024 || got.DiskBytes == 0 || got.Containers != 0 {
		t.Fatalf("capacity %+v", got)
	}
}
