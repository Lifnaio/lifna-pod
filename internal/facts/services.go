package facts

import (
	"context"
	"errors"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/lifnaio/lifna-pod/internal/protocol"
)

// ServicesEvery is how often a heartbeat also carries each container's use.
const ServicesEvery = 5 * time.Minute

// ServiceSampler measures each Lifna container from its cgroup. It keeps the CPU counters of the
// previous reading, so the CPU it reports is the average since then and not one lucky second.
type ServiceSampler struct {
	CgroupDir string
	Docker    string
	Every     time.Duration
	Now       func() time.Time

	last map[string]uint64
	at   time.Time
}

// DefaultServices measures the real host.
func DefaultServices() *ServiceSampler {
	return &ServiceSampler{CgroupDir: "/sys/fs/cgroup", Docker: "docker", Every: ServicesEvery, Now: time.Now}
}

// Sample returns nil between readings, on the first one (nothing to compare the CPU counters with)
// and when Docker can't be asked.
func (s *ServiceSampler) Sample(ctx context.Context) []protocol.ServiceUsage {
	now := s.Now()
	if !s.at.IsZero() && now.Sub(s.at) < s.Every {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, s.Docker, "ps", "--no-trunc", "--filter", "label=lifna.site", "--format", "{{.ID}} {{.Names}}").Output()
	if err != nil {
		return nil
	}

	elapsed := now.Sub(s.at)
	counters := map[string]uint64{}
	var services []protocol.ServiceUsage
	for _, line := range strings.Split(string(out), "\n") {
		id, name, ok := strings.Cut(strings.TrimSpace(line), " ")
		if !ok {
			continue
		}
		cpu, usage, err := s.read(id)
		if err != nil {
			continue
		}
		counters[id] = cpu
		// A container that is new or restarted since the last reading counts from zero.
		if before := s.last[id]; before <= cpu {
			cpu -= before
		}
		usage.Container = name
		usage.CPUPercent = math.Round(float64(cpu)/float64(elapsed.Microseconds())*10000) / 100
		services = append(services, usage)
	}
	first := s.at.IsZero()
	s.last, s.at = counters, now
	if first {
		return nil
	}
	return services
}

// read returns the container's total CPU time in microseconds and its memory.
func (s *ServiceSampler) read(id string) (uint64, protocol.ServiceUsage, error) {
	var usage protocol.ServiceUsage
	// Docker's systemd driver (Ubuntu's default) and its cgroupfs driver name the group differently.
	dir := filepath.Join(s.CgroupDir, "system.slice", "docker-"+id+".scope")
	if _, err := os.Stat(dir); err != nil {
		dir = filepath.Join(s.CgroupDir, "docker", id)
	}
	cpu, ok := statValue(filepath.Join(dir, "cpu.stat"), "usage_usec")
	if !ok {
		return 0, usage, errors.New("no cpu.stat")
	}
	raw, err := os.ReadFile(filepath.Join(dir, "memory.current"))
	if err != nil {
		return 0, usage, err
	}
	if usage.MemoryBytes, err = strconv.ParseUint(strings.TrimSpace(string(raw)), 10, 64); err != nil {
		return 0, usage, err
	}
	// The kernel drops this file cache whenever memory is needed; docker stats leaves it out too.
	if cache, ok := statValue(filepath.Join(dir, "memory.stat"), "inactive_file"); ok && cache < usage.MemoryBytes {
		usage.MemoryBytes -= cache
	}
	// "max" means no cap, reported as 0.
	if raw, err := os.ReadFile(filepath.Join(dir, "memory.max")); err == nil {
		usage.MemoryLimitBytes, _ = strconv.ParseUint(strings.TrimSpace(string(raw)), 10, 64)
	}
	return cpu, usage, nil
}

func statValue(path, key string) (uint64, bool) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0, false
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if k, v, ok := strings.Cut(line, " "); ok && k == key {
			n, err := strconv.ParseUint(v, 10, 64)
			return n, err == nil
		}
	}
	return 0, false
}
