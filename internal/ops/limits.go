package ops

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// LimitsCapability is advertised so Core only raises a cap on a Pod that can also lower it again.
const LimitsCapability = "environment.limits@1"

// environmentLimits changes a running environment's memory cap in place, without a restart. Lowering
// it below what the site is using would make the kernel kill PHP, so that is refused unless Core
// says a restart follows anyway (force).
func environmentLimits(d Docker) Handler {
	return func(ctx context.Context, raw json.RawMessage, r Reporter) (map[string]any, error) {
		s, err := decodeSpec(raw, false)
		if err != nil {
			return nil, err
		}
		var p struct {
			Force bool `json:"force"`
		}
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, fmt.Errorf("params: %w", err)
		}
		if s.Limits.Memory == "" {
			return nil, errors.New("params.limits.memory is required")
		}
		exists, err := ownedBy(ctx, d, s.Container, s.Site)
		if err != nil {
			return nil, err
		}
		if !exists {
			return map[string]any{"existed": false}, nil
		}
		if !p.Force {
			out, err := d.Run(ctx, "stats", "--no-stream", "--format", "{{.MemUsage}}", s.Container)
			if err != nil {
				return nil, err
			}
			used, err := usedBytes(string(out))
			if err != nil {
				return nil, err
			}
			if limit := limitBytes(s.Limits.Memory); used > limit*0.9 {
				return nil, fmt.Errorf("%s is using %.0f MB, too close to a cap of %s to lower it safely", s.Container, used/(1<<20), s.Limits.Memory)
			}
		}
		r.Progress("set memory cap", 50)
		if _, err := d.Run(ctx, "update", "--memory", s.Limits.Memory, "--memory-swap", s.Limits.Memory, s.Container); err != nil {
			return nil, err
		}
		return map[string]any{"existed": true, "memory": s.Limits.Memory}, nil
	}
}

// limitBytes reads a value memoryLimit has already accepted.
func limitBytes(v string) float64 {
	n, _ := strconv.ParseFloat(v[:len(v)-1], 64)
	return n * map[byte]float64{'k': 1 << 10, 'm': 1 << 20, 'g': 1 << 30}[v[len(v)-1]]
}

// usedBytes reads the first half of docker stats' "812.4MiB / 2GiB".
func usedBytes(out string) (float64, error) {
	used, _, _ := strings.Cut(strings.TrimSpace(out), " ")
	for _, u := range []struct {
		suffix string
		size   float64
	}{{"TiB", 1 << 40}, {"GiB", 1 << 30}, {"MiB", 1 << 20}, {"KiB", 1 << 10}, {"B", 1}} {
		if number, ok := strings.CutSuffix(used, u.suffix); ok {
			if n, err := strconv.ParseFloat(number, 64); err == nil {
				return n * u.size, nil
			}
			break
		}
	}
	return 0, fmt.Errorf("could not read the memory in use from docker stats: %q", strings.TrimSpace(out))
}
