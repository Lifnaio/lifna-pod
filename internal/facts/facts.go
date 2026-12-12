// Package facts measures the host for heartbeats. It reads /proc and statfs only, so it needs no root.
package facts

import (
	"bufio"
	"context"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/lifnaio/lifna-pod/internal/protocol"
)

// Collector gathers capacity. Fields are swappable for tests.
type Collector struct {
	ProcDir  string
	DiskPath string
	Docker   string
}

// Default measures the real host.
func Default() Collector {
	disk := "/var/lib/docker"
	if _, err := os.Stat(disk); err != nil {
		disk = "/"
	}
	return Collector{ProcDir: "/proc", DiskPath: disk, Docker: "docker"}
}

// Capacity returns the current measurements; a reading that fails is reported as zero.
func (c Collector) Capacity(ctx context.Context) protocol.Capacity {
	cap := protocol.Capacity{CPUCores: runtime.NumCPU()}
	if f, err := os.Open(c.ProcDir + "/loadavg"); err == nil {
		cap.Load1m = parseLoad(f)
		f.Close()
	}
	if f, err := os.Open(c.ProcDir + "/meminfo"); err == nil {
		cap.MemoryBytes, cap.MemoryUsedBytes = parseMeminfo(f)
		f.Close()
	}
	var fs syscall.Statfs_t
	if err := syscall.Statfs(c.DiskPath, &fs); err == nil {
		total := fs.Blocks * uint64(fs.Bsize)
		free := fs.Bavail * uint64(fs.Bsize)
		cap.DiskBytes, cap.DiskUsedBytes = total, total-free
	}
	cap.Containers = c.containers(ctx)
	return cap
}

func (c Collector) containers(ctx context.Context) int {
	if c.Docker == "" {
		return 0
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, c.Docker, "ps", "-q", "--filter", "label=lifna.site").Output()
	if err != nil {
		return 0
	}
	return len(strings.Fields(string(out)))
}

func parseLoad(r io.Reader) float64 {
	b, _ := io.ReadAll(io.LimitReader(r, 256))
	fields := strings.Fields(string(b))
	if len(fields) == 0 {
		return 0
	}
	v, _ := strconv.ParseFloat(fields[0], 64)
	return v
}

func parseMeminfo(r io.Reader) (total, used uint64) {
	var available uint64
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 {
			continue
		}
		kb, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			continue
		}
		switch fields[0] {
		case "MemTotal:":
			total = kb * 1024
		case "MemAvailable:":
			available = kb * 1024
		}
	}
	if available > total {
		available = total
	}
	return total, total - available
}
