// Package ops is the fixed catalogue of operations a Pod runs for Core. Core can only ask for
// operations listed here, each with validated parameters; there is no way to run arbitrary commands.
package ops

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os/exec"
	"regexp"
	"sort"
	"strings"
)

// Reporter lets an operation send progress and log lines to Core.
type Reporter interface {
	Progress(step string, percent int)
	Log(level, message string)
}

// Handler runs one operation and returns a JSON-able result.
type Handler func(ctx context.Context, params json.RawMessage, r Reporter) (map[string]any, error)

// ExecResult is a finished docker command whose exit code matters to the caller.
type ExecResult struct {
	Stdout   []byte
	Stderr   []byte
	ExitCode int
}

// Docker runs the docker CLI. Tests replace it. Run fails on a non-zero exit; Exec reports it.
type Docker interface {
	Run(ctx context.Context, args ...string) ([]byte, error)
	Exec(ctx context.Context, stdin []byte, args ...string) (ExecResult, error)
}

// CLI is the real docker binary.
type CLI struct{ Binary string }

// Run executes docker with the given arguments and returns stdout.
func (c CLI) Run(ctx context.Context, args ...string) ([]byte, error) {
	bin := c.Binary
	if bin == "" {
		bin = "docker"
	}
	cmd := exec.CommandContext(ctx, bin, args...)
	out, err := cmd.Output()
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			return out, fmt.Errorf("docker %s: %s", args[0], strings.TrimSpace(string(ee.Stderr)))
		}
		return out, err
	}
	return out, nil
}

// Exec runs docker with optional stdin and returns the exit code instead of failing on it.
func (c CLI) Exec(ctx context.Context, stdin []byte, args ...string) (ExecResult, error) {
	bin := c.Binary
	if bin == "" {
		bin = "docker"
	}
	cmd := exec.CommandContext(ctx, bin, args...)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	res := ExecResult{Stdout: stdout.Bytes(), Stderr: stderr.Bytes()}
	if ee, ok := err.(*exec.ExitError); ok {
		res.ExitCode = ee.ExitCode()
		return res, nil
	}
	return res, err
}

// Registry maps "operation@version" to its handler.
type Registry map[string]Handler

// Capabilities lists what this Pod advertises to Core, sorted.
func (r Registry) Capabilities() []string {
	caps := make([]string, 0, len(r))
	for k := range r {
		caps = append(caps, k)
	}
	sort.Strings(caps)
	return caps
}

// Default returns the operations this build supports.
func Default(d Docker) Registry {
	reg := Registry{
		"pod.reconcile@1":      reconcile(d),
		"environment.health@1": environmentHealth(d),
		"environment.ensure@1": environmentEnsure(d),
		"environment.start@1":  environmentStart(d),
		"environment.stop@1":   environmentStop(d),
		"environment.drush@1":  environmentDrush(d),
		"resources.remove@1":   resourcesRemove(d),
		"database.ensure@1":    databaseEnsure(d),
		"git.fetch@1":          gitFetch(d),
		"git.push@1":           gitPush(d),
		"environment.exec@1":   environmentExec(d),
	}
	if sd, ok := d.(StreamDocker); ok {
		// No overall timeout: large archives take a while, and the job's own deadline stops them.
		client := &http.Client{Transport: http.DefaultTransport}
		reg["environment.backup@1"] = environmentBackup(sd, client)
		reg["environment.restore@1"] = environmentRestore(sd, client)
	}
	return reg
}

var containerName = regexp.MustCompile(`^lifna-[a-z0-9][a-z0-9-]{0,100}$`)

type containerSummary struct {
	Name   string `json:"name"`
	State  string `json:"state"`
	Status string `json:"status"`
	Site   string `json:"site"`
	Role   string `json:"role,omitempty"`
}

func reconcile(d Docker) Handler {
	return func(ctx context.Context, _ json.RawMessage, r Reporter) (map[string]any, error) {
		r.Progress("list containers", 10)
		out, err := d.Run(ctx, "ps", "-a", "--filter", "label=lifna.site", "--format", "{{json .}}")
		if err != nil {
			return nil, err
		}
		var containers []containerSummary
		for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			if line == "" {
				continue
			}
			var row struct{ Names, State, Status, Labels string }
			if err := json.Unmarshal([]byte(line), &row); err != nil {
				continue
			}
			labels := parseLabels(row.Labels)
			containers = append(containers, containerSummary{Name: row.Names, State: row.State, Status: row.Status, Site: labels["lifna.site"], Role: labels["lifna.role"]})
		}
		r.Log("info", fmt.Sprintf("found %d Lifna containers", len(containers)))
		return map[string]any{"containers": containers}, nil
	}
}

func environmentHealth(d Docker) Handler {
	return func(ctx context.Context, raw json.RawMessage, r Reporter) (map[string]any, error) {
		var p struct {
			Container string `json:"container"`
			HTTP      bool   `json:"http"`
		}
		if err := json.Unmarshal(raw, &p); err != nil || !containerName.MatchString(p.Container) {
			return nil, fmt.Errorf("params.container must match %s", containerName)
		}
		r.Progress("inspect", 20)
		out, err := d.Run(ctx, "inspect", "--format", "{{json .}}", p.Container)
		if err != nil {
			return map[string]any{"exists": false, "running": false}, nil
		}
		var info struct {
			State struct {
				Status  string
				Running bool
				Health  *struct{ Status string }
			}
			Config struct {
				Image  string
				Labels map[string]string
			}
		}
		if err := json.Unmarshal(out, &info); err != nil {
			return nil, fmt.Errorf("docker inspect output: %w", err)
		}
		// Only containers Lifna created are reported; this stops a job naming some other workload.
		if _, ok := info.Config.Labels["lifna.site"]; !ok {
			return nil, fmt.Errorf("%s is not a Lifna container", p.Container)
		}
		health := ""
		if info.State.Health != nil {
			health = info.State.Health.Status
		}
		// The image reference the container was started from lets Core tell whether it runs the current runner.
		res := map[string]any{"exists": true, "running": info.State.Running, "status": info.State.Status, "health": health, "image": info.Config.Image}
		if p.HTTP && info.State.Running {
			r.Progress("http", 60)
			res["http_status"] = httpStatus(ctx, d, p.Container)
		}
		return res, nil
	}
}

func parseLabels(s string) map[string]string {
	labels := map[string]string{}
	for _, kv := range strings.Split(s, ",") {
		k, v, ok := strings.Cut(kv, "=")
		if ok {
			labels[k] = v
		}
	}
	return labels
}
