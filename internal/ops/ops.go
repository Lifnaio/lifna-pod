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

// Option configures Default.
type Option func(*options)

type options struct{ stateDir string }

// WithStateDir keeps runner refresh journals under dir. Without it the Pod does not offer
// environment.refresh-runner, because a refresh it could not journal could not be recovered.
func WithStateDir(dir string) Option { return func(o *options) { o.stateDir = dir } }

// Default returns the operations this build supports.
func Default(d Docker, opts ...Option) Registry {
	var o options
	for _, opt := range opts {
		opt(&o)
	}
	var st *runnerState
	if o.stateDir != "" {
		st = newRunnerState(o.stateDir)
	}
	reg := Registry{
		"pod.reconcile@1":      reconcile(d),
		"environment.health@1": environmentHealth(d, st),
		"environment.ensure@1": guarded(st, true, environmentEnsure(d)),
		"environment.start@1":  guarded(st, true, environmentStart(d)),
		"environment.stop@1":   guarded(st, true, environmentStop(d)),
		LimitsCapability:       guarded(st, true, environmentLimits(d)),
		"environment.drush@1":  guarded(st, false, environmentDrush(d)),
		"resources.remove@1":   guarded(st, false, resourcesRemove(d)),
		"database.ensure@1":    databaseEnsure(d),
		ResourcesCapability:    siteResources(d),
		"git.fetch@1":          gitFetch(d),
		"git.push@1":           gitPush(d),
		"environment.exec@1":   guarded(st, false, environmentExec(d)),
	}
	if st != nil {
		reg[RefreshRunnerCapability] = environmentRefreshRunner(d, st)
		reg[RefreshRunnerGitCapability] = environmentRefreshRunner(d, st)
	}
	if sd, ok := d.(StreamDocker); ok {
		// No overall timeout: large archives take a while, and the job's own deadline stops them.
		client := &http.Client{Transport: http.DefaultTransport}
		reg["environment.backup@1"] = guarded(st, false, environmentBackup(sd, client))
		reg["environment.backup@2"] = guarded(st, false, environmentCopy(sd, client))
		reg["environment.restore@1"] = guarded(st, true, environmentRestore(sd, client))
		reg["environment.export@1"] = guarded(st, false, environmentExport(sd, client))
		reg["environment.import@1"] = guarded(st, true, environmentImport(sd, client))
	}
	return reg
}

// guarded refuses an operation on an environment whose runner refresh is unresolved and, for
// lifecycle operations, holds the environment's lock so a refresh can't start underneath it.
func guarded(st *runnerState, lock bool, h Handler) Handler {
	if st == nil {
		return h
	}
	return func(ctx context.Context, raw json.RawMessage, r Reporter) (map[string]any, error) {
		var p struct {
			Container  string   `json:"container"`
			Containers []string `json:"containers"`
		}
		_ = json.Unmarshal(raw, &p)
		names := []string{}
		for _, c := range append(p.Containers, p.Container) {
			if containerName.MatchString(c) {
				names = append(names, c)
			}
		}
		if lock && containerName.MatchString(p.Container) {
			unlock, err := st.lock(p.Container)
			if err != nil {
				return nil, err
			}
			defer unlock()
		}
		if err := st.guard(names...); err != nil {
			return nil, err
		}
		return h(ctx, raw, r)
	}
}

var containerName = regexp.MustCompile(`^lifna-[a-z0-9][a-z0-9-]{0,100}$`)

type containerSummary struct {
	Name   string `json:"name"`
	State  string `json:"state"`
	Status string `json:"status"`
	Site   string `json:"site"`
	Role   string `json:"role,omitempty"`
	// Transient containers belong to an in-progress runner refresh and must not be adopted or removed.
	Transient bool `json:"transient,omitempty"`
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
			role := labels["lifna.role"]
			// A refresh's stopped original and unstarted replacement are not environments.
			if m := txnSuffix.FindStringSubmatch(row.Names); m != nil {
				role = "runner-" + map[string]string{"next": "candidate", "prev": "rollback"}[m[1]]
			}
			containers = append(containers, containerSummary{Name: row.Names, State: row.State, Status: row.Status, Site: labels["lifna.site"], Role: role, Transient: role == "runner-candidate" || role == "runner-rollback"})
		}
		r.Log("info", fmt.Sprintf("found %d Lifna containers", len(containers)))
		return map[string]any{"containers": containers}, nil
	}
}

func environmentHealth(d Docker, st *runnerState) Handler {
	return func(ctx context.Context, raw json.RawMessage, r Reporter) (map[string]any, error) {
		var p struct {
			Container string `json:"container"`
			HTTP      bool   `json:"http"`
		}
		if err := json.Unmarshal(raw, &p); err != nil || !containerName.MatchString(p.Container) {
			return nil, fmt.Errorf("params.container must match %s", containerName)
		}
		r.Progress("inspect", 20)
		c, exists, err := inspectContainer(ctx, d, p.Container)
		if err != nil {
			// Not "missing": Core must not recreate an environment because Docker hiccupped.
			return nil, fmt.Errorf("could not inspect %s: %w", p.Container, err)
		}
		if !exists {
			res := map[string]any{"exists": false, "running": false}
			if txn := st.current(p.Container); txn != nil {
				res["runner_transaction"] = txn
			}
			return res, nil
		}
		// Only containers Lifna created are reported; this stops a job naming some other workload.
		if _, ok := c.Config.Labels["lifna.site"]; !ok {
			return nil, fmt.Errorf("%s is not a Lifna container", p.Container)
		}
		health := ""
		if c.State.Health != nil {
			health = c.State.Health.Status
		}
		// image is the reference the container was created from, kept for older Cores. image_id
		// is what it actually runs, and repo_digests are the registry digests Docker verified
		// for that image when it pulled it, so Core never has to trust a name or a label.
		res := map[string]any{
			"exists": true, "running": c.State.Running, "status": c.State.Status, "health": health,
			"image": c.Config.Image, "image_id": c.Image, "restart_count": c.RestartCount,
		}
		if info, ok, err := inspectImage(ctx, d, c.Image); err == nil && ok {
			res["repo_digests"] = info.RepoDigests
			res["platform"] = info.Os + "/" + info.Architecture
		}
		if txn := st.current(p.Container); txn != nil {
			res["runner_transaction"] = txn
		}
		if p.HTTP && c.State.Running {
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
