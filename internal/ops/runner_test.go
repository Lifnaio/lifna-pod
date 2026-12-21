package ops

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeImage is an image as the fake engine stores it, with how a runner from it behaves.
type fakeImage struct {
	ID          string
	RepoDigests []string
	Arch        string
	Env         []string
	PHP         string
	AppCode     int
	Location    string
	Drush       bool
	Crash       bool // the container exits right after starting
}

type fakeContainer struct {
	ID, Name, Image, ImageRef string
	Env                       []string
	Labels                    map[string]string
	Running                   bool
	RestartCount              int
	Volume, Mirror, Network   string
	ExtraMount                string
	Memory, Pids              int64
	NoComposer                bool
	AppCode                   int // overrides the image's answer when set
}

// fakeEngine is a small stateful Docker: containers, images and a registry, enough to check
// that a refresh leaves the right containers in the right state, not just which commands ran.
type fakeEngine struct {
	mu         sync.Mutex
	t          *testing.T
	containers map[string]*fakeContainer
	images     map[string]*fakeImage // by ID
	refs       map[string]string     // local reference -> image ID
	registry   map[string]*fakeImage // what a pull of a reference fetches
	pullErr    error
	failIf     func(args []string, e *fakeEngine) error
	calls      []string
	next       int
	violations []string
	restore    string
}

func newEngine(t *testing.T) *fakeEngine {
	return &fakeEngine{t: t, containers: map[string]*fakeContainer{}, images: map[string]*fakeImage{}, refs: map[string]string{}, registry: map[string]*fakeImage{}, restore: "unchanged"}
}

func (e *fakeEngine) find(ref string) *fakeContainer {
	if c, ok := e.containers[ref]; ok {
		return c
	}
	for _, c := range e.containers {
		if c.Name == ref {
			return c
		}
	}
	return nil
}

func (e *fakeEngine) byName(name string) *fakeContainer {
	for _, c := range e.containers {
		if c.Name == name {
			return c
		}
	}
	return nil
}

func (e *fakeEngine) image(ref string) *fakeImage {
	if img, ok := e.images[ref]; ok {
		return img
	}
	if id, ok := e.refs[ref]; ok {
		return e.images[id]
	}
	return nil
}

func (e *fakeEngine) containerJSON(c *fakeContainer) []byte {
	mounts := []map[string]any{{"Type": "volume", "Name": c.Volume, "Destination": "/var/www/html", "RW": true}}
	if c.Mirror != "" {
		mounts = append(mounts, map[string]any{"Type": "volume", "Name": c.Mirror, "Destination": MirrorPath, "RW": false})
	}
	if c.ExtraMount != "" {
		mounts = append(mounts, map[string]any{"Type": "bind", "Name": "", "Destination": c.ExtraMount, "RW": true})
	}
	status := "exited"
	if c.Running {
		status = "running"
	}
	pids := c.Pids
	b, _ := json.Marshal(map[string]any{
		"Id": c.ID, "Name": "/" + c.Name, "Image": c.Image, "RestartCount": c.RestartCount,
		"State":           map[string]any{"Status": status, "Running": c.Running, "Restarting": false, "Health": map[string]any{"Status": map[bool]string{true: "healthy", false: "unhealthy"}[c.Running]}},
		"Config":          map[string]any{"Image": c.ImageRef, "Env": c.Env, "Labels": c.Labels},
		"HostConfig":      map[string]any{"NetworkMode": c.Network, "RestartPolicy": map[string]any{"Name": "unless-stopped"}, "Memory": c.Memory, "MemorySwap": c.Memory, "PidsLimit": &pids},
		"Mounts":          mounts,
		"NetworkSettings": map[string]any{"Networks": map[string]any{c.Network: map[string]any{"Aliases": []string{}}}},
	})
	return b
}

func (e *fakeEngine) Run(_ context.Context, args ...string) ([]byte, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.calls = append(e.calls, strings.Join(args, " "))
	if e.failIf != nil {
		if err := e.failIf(args, e); err != nil {
			return nil, err
		}
	}
	last := args[len(args)-1]
	switch args[0] {
	case "inspect":
		c := e.find(last)
		if c == nil {
			return nil, errors.New("Error: No such object: " + last)
		}
		return e.containerJSON(c), nil
	case "image":
		img := e.image(last)
		if img == nil {
			return nil, errors.New("Error response from daemon: No such image: " + last)
		}
		arch := img.Arch
		if arch == "" {
			arch = HostArch
		}
		b, _ := json.Marshal(map[string]any{"Id": img.ID, "RepoDigests": img.RepoDigests, "Os": "linux", "Architecture": arch, "Config": map[string]any{"Env": img.Env}})
		return b, nil
	case "pull":
		if e.pullErr != nil {
			return nil, e.pullErr
		}
		img, ok := e.registry[last]
		if !ok {
			return nil, errors.New("manifest unknown")
		}
		e.images[img.ID] = img
		e.refs[last] = img.ID
		return nil, nil
	case "run":
		// Only the PHP probe uses docker run here.
		if !strings.Contains(strings.Join(args, " "), "--network none --cap-drop ALL") || strings.Contains(strings.Join(args, " "), "-v ") || strings.Contains(strings.Join(args, " "), "--env-file") {
			e.violations = append(e.violations, "probe is not isolated: "+strings.Join(args, " "))
		}
		for i, a := range args {
			if a == "--entrypoint" {
				img := e.image(args[i+2])
				if img == nil {
					return nil, errors.New("No such image")
				}
				return []byte(img.PHP + "\n"), nil
			}
		}
		return nil, errors.New("unexpected run")
	case "create":
		return e.create(args)
	case "stop":
		c := e.find(last)
		if c == nil {
			return nil, errors.New("No such container: " + last)
		}
		c.Running = false
	case "rename":
		c := e.find(args[1])
		if c == nil {
			return nil, errors.New("No such container: " + args[1])
		}
		if other := e.byName(args[2]); other != nil && other != c {
			return nil, errors.New("Conflict. The container name is already in use")
		}
		c.Name = args[2]
	case "start":
		c := e.find(last)
		if c == nil {
			return nil, errors.New("No such container: " + last)
		}
		for _, o := range e.containers {
			if o != c && o.Running && o.Volume == c.Volume {
				e.violations = append(e.violations, fmt.Sprintf("%s started while %s uses %s", c.Name, o.Name, c.Volume))
			}
		}
		if e.images[c.Image].Crash {
			c.RestartCount += 3
			return nil, nil
		}
		c.Running = true
	case "rm":
		c := e.find(last)
		if c == nil {
			return nil, errors.New("Error: No such container: " + last)
		}
		if c.Running && args[1] != "-f" {
			return nil, errors.New("cannot remove a running container")
		}
		delete(e.containers, c.ID)
	default:
		return nil, errors.New("unexpected docker " + args[0])
	}
	return nil, nil
}

func (e *fakeEngine) create(args []string) ([]byte, error) {
	c := &fakeContainer{Labels: map[string]string{}}
	pullNever := false
	for i := 1; i < len(args)-1; i++ {
		switch args[i] {
		case "--name":
			c.Name = args[i+1]
		case "--network":
			c.Network = args[i+1]
		case "--label":
			k, v, _ := strings.Cut(args[i+1], "=")
			c.Labels[k] = v
		case "-v":
			parts := strings.Split(args[i+1], ":")
			if parts[1] == "/var/www/html" {
				c.Volume = parts[0]
			} else {
				c.Mirror = parts[0]
			}
		case "--pids-limit":
			c.Pids, _ = strconv.ParseInt(args[i+1], 10, 64)
		case "--memory":
			n, _ := strconv.ParseInt(strings.TrimSuffix(args[i+1], "m"), 10, 64)
			c.Memory = n << 20
		case "--pull=never":
			pullNever = true
		case "--env-file":
			raw, _ := os.ReadFile(args[i+1])
			for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
				if line != "" {
					c.Env = append(c.Env, line)
				}
			}
		}
	}
	if !pullNever {
		e.violations = append(e.violations, "create without --pull=never")
	}
	ref := args[len(args)-1]
	img := e.image(ref)
	if img == nil {
		return nil, errors.New("No such image: " + ref)
	}
	if e.byName(c.Name) != nil {
		return nil, errors.New("Conflict. The container name is already in use")
	}
	e.next++
	c.ID = fmt.Sprintf("c%063d", e.next)
	c.Image, c.ImageRef = img.ID, ref
	c.Env = append(append([]string{}, img.Env...), c.Env...)
	e.containers[c.ID] = c
	return []byte(c.ID + "\n"), nil
}

func (e *fakeEngine) Exec(_ context.Context, _ []byte, args ...string) (ExecResult, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.calls = append(e.calls, strings.Join(args, " "))
	i := 1
	for i < len(args) && strings.HasPrefix(args[i], "-") {
		if args[i] == "-u" || args[i] == "-w" {
			i++
		}
		i++
	}
	c := e.find(args[i])
	if c == nil || !c.Running {
		return ExecResult{ExitCode: 1, Stderr: []byte("container is not running")}, nil
	}
	img := e.images[c.Image]
	cmd := strings.Join(args[i+1:], " ")
	ok := func(s string) (ExecResult, error) { return ExecResult{Stdout: []byte(s)}, nil }
	switch {
	case strings.HasPrefix(cmd, "php -r"):
		return ok(img.PHP)
	case strings.Contains(cmd, "composer_docroot"):
		return ok("/var/www/html/web")
	case strings.Contains(cmd, "vendor/autoload.php"):
		if c.NoComposer {
			return ExecResult{ExitCode: 1}, nil
		}
		return ok("")
	case strings.Contains(cmd, "lifna-healthz"):
		return ok("200")
	case strings.Contains(cmd, "http://localhost/"):
		code := img.AppCode
		if c.AppCode != 0 {
			code = c.AppCode
		}
		return ok(fmt.Sprintf("%d %s", code, img.Location))
	case strings.Contains(cmd, "drush status"):
		if img.Drush {
			return ok("Successful")
		}
		return ExecResult{ExitCode: 1}, nil
	case strings.Contains(cmd, "sha256sum") && strings.Contains(cmd, "cp -p \"$f\""):
		return ok("abc123 444 555")
	case strings.Contains(cmd, "echo restored"):
		return ok(e.restore)
	case strings.Contains(cmd, ".lifna-runner-"):
		return ok("")
	}
	return ExecResult{ExitCode: 127, Stderr: []byte("unexpected exec " + cmd)}, nil
}

func (e *fakeEngine) called(prefix string) int {
	e.mu.Lock()
	defer e.mu.Unlock()
	for i, c := range e.calls {
		if strings.HasPrefix(c, prefix) {
			return i
		}
	}
	return -1
}

var (
	oldImage = &fakeImage{ID: "sha256:" + strings.Repeat("0", 64), Env: []string{"PATH=/usr/local/bin", "PHP_VERSION=8.3.20"}, PHP: "8.3.20", AppCode: 200, Drush: true}
	digest   = "sha256:" + strings.Repeat("d", 64)
	pinned   = "ghcr.io/lifnaio/drupal-runner:8.3@" + digest
	byDigest = "ghcr.io/lifnaio/drupal-runner@" + digest
)

func newImage() *fakeImage {
	return &fakeImage{ID: "sha256:" + strings.Repeat("1", 64), RepoDigests: []string{byDigest}, Env: []string{"PATH=/usr/local/bin", "PHP_VERSION=8.3.31"}, PHP: "8.3.31", AppCode: 302, Location: "https://acme.example.com/user/login", Drush: true}
}

// healthyEnvironment is a running environment on the old runner with the new one in the registry.
func healthyEnvironment(t *testing.T) (*fakeEngine, *fakeContainer) {
	PollInterval = 0
	HeartbeatInterval = 0
	e := newEngine(t)
	old := *oldImage
	e.images[old.ID] = &old
	e.refs["ghcr.io/lifnaio/drupal-runner:8.3"] = old.ID
	e.registry[byDigest] = newImage()
	orig := &fakeContainer{
		ID: "a" + strings.Repeat("0", 63), Name: "lifna-acme-main", Image: old.ID, ImageRef: "ghcr.io/lifnaio/drupal-runner:8.3",
		Env:     append(append([]string{}, old.Env...), "LIFNA_SITE_NAME=Acme", "STRIPE_KEY=sk_live_secret", "LIFNA_GIT_MIRROR="+MirrorPath, "LIFNA_GIT_URL=https://github.com/acme/site.git", "LIFNA_GIT_BRANCH=main"),
		Labels:  map[string]string{"lifna.site": "acme", "traefik.enable": "true", "traefik.http.routers.acme-main.rule": "Host(`acme.example.com`)", "traefik.docker.network": "lifna-acme-net"},
		Running: true, Volume: "lifna-acme-main-7-data", Mirror: "lifna-acme-main-7-git", Network: "lifna-acme-net", Memory: 1536 << 20, Pids: 2048,
	}
	e.containers[orig.ID] = orig
	return e, orig
}

func refreshParamsJSON(mutate func(map[string]any)) json.RawMessage {
	p := map[string]any{
		"site": "acme", "container": "lifna-acme-main", "volume": "lifna-acme-main-7-data", "network": "lifna-acme-net",
		"image": pinned, "php_version": "8.3", "minimum_php": "8.3.31", "host": "acme.example.com", "require_digest": true,
		"health_timeout_seconds": 1, "stable_seconds": 0,
	}
	if mutate != nil {
		mutate(p)
	}
	b, _ := json.Marshal(p)
	return b
}

func refresh(t *testing.T, e *fakeEngine, dir string, params json.RawMessage) (map[string]any, error) {
	t.Helper()
	return refreshCtx(context.Background(), t, e, dir, params)
}

func refreshCtx(ctx context.Context, t *testing.T, e *fakeEngine, dir string, params json.RawMessage) (map[string]any, error) {
	t.Helper()
	h := Default(e, WithStateDir(dir))[RefreshRunnerCapability]
	if h == nil {
		t.Fatal("refresh-runner not advertised")
	}
	res, err := h(ctx, params, &nopReporter{})
	if len(e.violations) > 0 {
		t.Fatalf("unsafe Docker use: %v", e.violations)
	}
	return res, err
}

// assertOnlyOriginal checks the environment is exactly as it was: one container, the original.
func assertOnlyOriginal(t *testing.T, e *fakeEngine, orig *fakeContainer) {
	t.Helper()
	if len(e.containers) != 1 {
		t.Fatalf("expected only the original container, got %d: %v", len(e.containers), e.calls)
	}
	c := e.containers[orig.ID]
	if c == nil || c.Name != "lifna-acme-main" || !c.Running || c.Image != oldImage.ID {
		t.Fatalf("original not serving: %+v", c)
	}
}

func assertNotMutated(t *testing.T, e *fakeEngine, orig *fakeContainer) {
	t.Helper()
	assertOnlyOriginal(t, e, orig)
	for _, c := range e.calls {
		for _, verb := range []string{"stop", "rename", "create", "start", "rm"} {
			if strings.HasPrefix(c, verb+" ") && !strings.Contains(c, "lifna-probe-") {
				t.Fatalf("preflight failure ran docker %s: %v", verb, e.calls)
			}
		}
	}
}

func activeJournal(t *testing.T, dir string) *runnerTxn {
	t.Helper()
	txn, err := newRunnerState(dir).load("lifna-acme-main")
	if err != nil {
		t.Fatal(err)
	}
	return txn
}

func TestRefreshReplacesTheRunnerAndKeepsTenantConfiguration(t *testing.T) {
	e, orig := healthyEnvironment(t)
	dir := t.TempDir()
	res, err := refresh(t, e, dir, refreshParamsJSON(nil))
	if err != nil {
		t.Fatalf("%v %v", err, res)
	}
	if res["outcome"] != OutcomeUpdated || res["previous_image_id"] != oldImage.ID || res["resulting_image_id"] != newImage().ID || res["requested_digest"] != digest {
		t.Fatalf("result %v", res)
	}
	if len(e.containers) != 1 {
		t.Fatalf("expected one container, got %v", e.containers)
	}
	var c *fakeContainer
	for _, x := range e.containers {
		c = x
	}
	if c.ID == orig.ID || c.Name != "lifna-acme-main" || !c.Running || c.Image != newImage().ID || c.ImageRef != byDigest {
		t.Fatalf("replacement %+v", c)
	}
	if c.Volume != orig.Volume || c.Mirror != orig.Mirror || c.Network != orig.Network || c.Memory != orig.Memory || c.Pids != 2048 {
		t.Fatalf("mounts or limits not preserved: %+v", c)
	}
	for k, v := range orig.Labels {
		if c.Labels[k] != v {
			t.Fatalf("label %s lost: %v", k, c.Labels)
		}
	}
	env := strings.Join(c.Env, "\n")
	for _, want := range []string{"STRIPE_KEY=sk_live_secret", "LIFNA_SITE_NAME=Acme", "LIFNA_GIT_URL=https://github.com/acme/site.git", "PHP_VERSION=8.3.31"} {
		if !strings.Contains(env, want) {
			t.Fatalf("env missing %s: %v", want, c.Env)
		}
	}
	if strings.Contains(env, "PHP_VERSION=8.3.20") {
		t.Fatalf("old image default copied over the new one: %v", c.Env)
	}
	for _, call := range e.calls {
		if strings.Contains(call, "sk_live_secret") {
			t.Fatalf("secret on a command line: %s", call)
		}
	}
	pull, create, stop, start := e.called("pull -q "+byDigest), e.called("create "), e.called("stop "), e.called("start ")
	if pull < 0 || create < pull || stop < create || start < stop {
		t.Fatalf("expected pull, create, stop, start in order: %v", e.calls)
	}
	if activeJournal(t, dir) != nil {
		t.Fatal("journal left open after a committed refresh")
	}
	hist, _ := filepath.Glob(filepath.Join(dir, "runner-transactions", "history", "*.json"))
	if len(hist) != 1 {
		t.Fatalf("expected a history record, got %v", hist)
	}
}

func TestRefreshNeverInterruptsTheSiteWhenTheRegistryIsDown(t *testing.T) {
	e, orig := healthyEnvironment(t)
	e.pullErr = errors.New("registry unreachable")
	res, err := refresh(t, e, t.TempDir(), refreshParamsJSON(nil))
	if err == nil || res["outcome"] != OutcomePreflightFailed || res["failed_stage"] != "prepare_image" {
		t.Fatalf("res %v err %v", res, err)
	}
	assertNotMutated(t, e, orig)
}

func TestRefreshRefusesAPulledImageWithoutTheRequestedDigest(t *testing.T) {
	e, orig := healthyEnvironment(t)
	e.registry[byDigest].RepoDigests = []string{"ghcr.io/lifnaio/drupal-runner@sha256:" + strings.Repeat("e", 64)}
	res, err := refresh(t, e, t.TempDir(), refreshParamsJSON(nil))
	if err == nil || res["failed_stage"] != "prepare_image" {
		t.Fatalf("res %v err %v", res, err)
	}
	assertNotMutated(t, e, orig)
}

func TestRefreshRefusesAnImageForAnotherPlatform(t *testing.T) {
	e, orig := healthyEnvironment(t)
	e.registry[byDigest].Arch = "s390x"
	res, err := refresh(t, e, t.TempDir(), refreshParamsJSON(nil))
	if err == nil || res["failed_stage"] != "prepare_image" || !strings.Contains(err.Error(), "s390x") {
		t.Fatalf("res %v err %v", res, err)
	}
	assertNotMutated(t, e, orig)
}

func TestRefreshRefusesAnUnpatchedPHP(t *testing.T) {
	e, orig := healthyEnvironment(t)
	e.registry[byDigest].PHP = "8.3.30"
	res, err := refresh(t, e, t.TempDir(), refreshParamsJSON(nil))
	if err == nil || res["failed_stage"] != "verify_php" || !strings.Contains(err.Error(), "older than the patched 8.3.31") {
		t.Fatalf("res %v err %v", res, err)
	}
	assertNotMutated(t, e, orig)
}

func TestRefreshRefusesTheWrongPHPMinor(t *testing.T) {
	e, orig := healthyEnvironment(t)
	e.registry[byDigest].PHP = "8.4.20"
	res, err := refresh(t, e, t.TempDir(), refreshParamsJSON(func(p map[string]any) { p["minimum_php"] = "" }))
	if err == nil || res["failed_stage"] != "verify_php" {
		t.Fatalf("res %v err %v", res, err)
	}
	assertNotMutated(t, e, orig)
}

func TestSecurityRefreshNeedsADigestAndNeverFallsBackToACachedTag(t *testing.T) {
	e, orig := healthyEnvironment(t)
	if _, err := refresh(t, e, t.TempDir(), refreshParamsJSON(func(p map[string]any) { p["image"] = "ghcr.io/lifnaio/drupal-runner:8.3" })); err == nil || !strings.Contains(err.Error(), "pinned by digest") {
		t.Fatalf("expected a digest to be required, got %v", err)
	}
	e.pullErr = errors.New("registry unreachable")
	res, err := refresh(t, e, t.TempDir(), refreshParamsJSON(func(p map[string]any) {
		p["image"] = "ghcr.io/lifnaio/drupal-runner:8.3"
		p["require_digest"] = false
	}))
	if err == nil || res["failed_stage"] != "prepare_image" {
		t.Fatalf("used the stale cached tag: %v %v", res, err)
	}
	assertNotMutated(t, e, orig)
}

func TestRefreshRefusesAnEnvironmentThatHasDrifted(t *testing.T) {
	cases := map[string]func(c *fakeContainer){
		"bind mount":     func(c *fakeContainer) { c.ExtraMount = "/etc" },
		"other volume":   func(c *fakeContainer) { c.Volume = "lifna-acme-main-8-data" },
		"other network":  func(c *fakeContainer) { c.Network = "lifna-net" },
		"foreign labels": func(c *fakeContainer) { c.Labels["com.example.tool"] = "x" },
	}
	for name, mutate := range cases {
		e, orig := healthyEnvironment(t)
		mutate(orig)
		res, err := refresh(t, e, t.TempDir(), refreshParamsJSON(nil))
		if err == nil || res["failed_stage"] != "validate_layout" {
			t.Fatalf("%s: res %v err %v", name, res, err)
		}
		if e.called("stop ") >= 0 || e.called("create ") >= 0 {
			t.Fatalf("%s: mutated a drifted environment", name)
		}
	}
}

func TestRefreshRefusesAnotherSitesContainer(t *testing.T) {
	e, orig := healthyEnvironment(t)
	orig.Labels["lifna.site"] = "other"
	if _, err := refresh(t, e, t.TempDir(), refreshParamsJSON(nil)); err == nil || !strings.Contains(err.Error(), "not a Lifna container for site acme") {
		t.Fatalf("got %v", err)
	}
	if e.called("stop ") >= 0 {
		t.Fatal("stopped another site's container")
	}
}

func TestRefreshRefusesASiteThatIsAlreadyUnhealthy(t *testing.T) {
	e, orig := healthyEnvironment(t)
	orig.AppCode = 500
	res, err := refresh(t, e, t.TempDir(), refreshParamsJSON(nil))
	if err == nil || res["failed_stage"] != "baseline_health" || !strings.Contains(err.Error(), "before the refresh") {
		t.Fatalf("res %v err %v", res, err)
	}
	assertNotMutated(t, e, orig)
}

func TestRefreshRefusesASiteTheEntrypointWouldReinstall(t *testing.T) {
	e, orig := healthyEnvironment(t)
	orig.NoComposer = true
	res, err := refresh(t, e, t.TempDir(), refreshParamsJSON(nil))
	if err == nil || res["failed_stage"] != "baseline_health" || !strings.Contains(err.Error(), "composer.json") {
		t.Fatalf("res %v err %v", res, err)
	}
	assertNotMutated(t, e, orig)
}

func TestRefreshOfACurrentEnvironmentStillChecksItsHealth(t *testing.T) {
	e, orig := healthyEnvironment(t)
	img := newImage()
	e.images[img.ID] = img
	e.refs[byDigest] = img.ID
	orig.Image = img.ID
	res, err := refresh(t, e, t.TempDir(), refreshParamsJSON(nil))
	if err != nil || res["outcome"] != OutcomeAlreadyCurrent || res["resulting_image_id"] != img.ID {
		t.Fatalf("res %v err %v", res, err)
	}
	if e.called("pull ") >= 0 || e.called("stop ") >= 0 || e.called("create ") >= 0 {
		t.Fatalf("touched a current environment: %v", e.calls)
	}
	if e.called("exec "+orig.ID+" curl") < 0 {
		t.Fatalf("health not checked: %v", e.calls)
	}

	orig.AppCode = 500
	if res, err := refresh(t, e, t.TempDir(), refreshParamsJSON(nil)); err == nil || res["failed_stage"] != "baseline_health" {
		t.Fatalf("an unhealthy current environment passed: %v %v", res, err)
	}
}

func assertRolledBack(t *testing.T, e *fakeEngine, orig *fakeContainer, dir string, res map[string]any, err error, stage string) {
	t.Helper()
	if err == nil || res["outcome"] != OutcomeRolledBack {
		t.Fatalf("expected a rollback: res %v err %v", res, err)
	}
	if !strings.HasPrefix(fmt.Sprint(res["failed_stage"]), stage) {
		t.Fatalf("failed stage %v, want %s", res["failed_stage"], stage)
	}
	if res["resulting_image_id"] != oldImage.ID || res["rollback"].(map[string]any)["ok"] != true {
		t.Fatalf("result %v", res)
	}
	assertOnlyOriginal(t, e, orig)
	if activeJournal(t, dir) != nil {
		t.Fatal("journal left open after a rollback")
	}
}

func TestRefreshRollsBackWhenTheNewRunnerIsUnhealthy(t *testing.T) {
	e, orig := healthyEnvironment(t)
	e.registry[byDigest].AppCode = 500
	dir := t.TempDir()
	res, err := refresh(t, e, dir, refreshParamsJSON(nil))
	assertRolledBack(t, e, orig, dir, res, err, "health_app")
}

func TestRefreshDoesNotAcceptARedirectToTheInstaller(t *testing.T) {
	e, orig := healthyEnvironment(t)
	e.registry[byDigest].Location = "https://acme.example.com/core/install.php"
	dir := t.TempDir()
	res, err := refresh(t, e, dir, refreshParamsJSON(nil))
	assertRolledBack(t, e, orig, dir, res, err, "health_app")
}

func TestRefreshRollsBackWhenDrushCannotBootstrap(t *testing.T) {
	e, orig := healthyEnvironment(t)
	e.registry[byDigest].Drush = false
	dir := t.TempDir()
	res, err := refresh(t, e, dir, refreshParamsJSON(nil))
	assertRolledBack(t, e, orig, dir, res, err, "health_drush")
}

func TestRefreshRollsBackACrashingRunner(t *testing.T) {
	e, orig := healthyEnvironment(t)
	e.registry[byDigest].Crash = true
	dir := t.TempDir()
	res, err := refresh(t, e, dir, refreshParamsJSON(nil))
	assertRolledBack(t, e, orig, dir, res, err, "health_running")
}

func TestRefreshRollsBackWhenTheRouterCannotReachTheSite(t *testing.T) {
	e, orig := healthyEnvironment(t)
	defer func(p func(context.Context, string) (int, string, error)) { RouteProbe = p }(RouteProbe)
	RouteProbe = func(context.Context, string) (int, string, error) {
		for _, c := range e.containers {
			if c.Running && c.Name == "lifna-acme-main" && c.ID == orig.ID {
				return 200, "", nil
			}
		}
		return 502, "", nil
	}
	dir := t.TempDir()
	res, err := refresh(t, e, dir, refreshParamsJSON(func(p map[string]any) { p["route_host"] = "acme.example.com" }))
	assertRolledBack(t, e, orig, dir, res, err, "health_route")
}

func TestRefreshRollsBackFromEveryFailedCutoverStep(t *testing.T) {
	for _, step := range []string{"stop", "rename-original", "rename-candidate", "start"} {
		e, orig := healthyEnvironment(t)
		failed := false
		e.failIf = func(args []string, e *fakeEngine) error {
			if failed {
				return nil
			}
			hit := false
			switch step {
			case "stop":
				hit = args[0] == "stop" && args[len(args)-1] == orig.ID
			case "rename-original":
				hit = args[0] == "rename" && args[1] == orig.ID
			case "rename-candidate":
				hit = args[0] == "rename" && args[1] != orig.ID && args[2] == "lifna-acme-main"
			case "start":
				hit = args[0] == "start" && args[1] != orig.ID
			}
			if hit {
				failed = true
				return errors.New("docker " + step + " failed")
			}
			return nil
		}
		dir := t.TempDir()
		res, err := refresh(t, e, dir, refreshParamsJSON(nil))
		want := map[string]string{"stop": "stop_original", "rename-original": "rename_original", "rename-candidate": "rename_candidate", "start": "start_candidate"}[step]
		assertRolledBack(t, e, orig, dir, res, err, want)
	}
}

func TestAFailedCreateLeavesTheSiteUntouched(t *testing.T) {
	e, orig := healthyEnvironment(t)
	e.failIf = func(args []string, _ *fakeEngine) error {
		if args[0] == "create" {
			return errors.New("no space left on device")
		}
		return nil
	}
	dir := t.TempDir()
	res, err := refresh(t, e, dir, refreshParamsJSON(nil))
	if err == nil || res["outcome"] != OutcomePreflightFailed || res["failed_stage"] != "create_candidate" {
		t.Fatalf("res %v err %v", res, err)
	}
	assertOnlyOriginal(t, e, orig)
	if e.called("stop ") >= 0 {
		t.Fatal("stopped the site after a failed create")
	}
	if activeJournal(t, dir) != nil {
		t.Fatal("journal left open")
	}
}

func TestRollbackStillRunsWhenTheJobIsCancelled(t *testing.T) {
	e, orig := healthyEnvironment(t)
	e.registry[byDigest].AppCode = 500
	ctx, cancel := context.WithCancel(context.Background())
	e.failIf = func(args []string, _ *fakeEngine) error {
		if args[0] == "start" && args[1] != orig.ID {
			cancel()
		}
		return nil
	}
	dir := t.TempDir()
	res, err := refreshCtx(ctx, t, e, dir, refreshParamsJSON(nil))
	if err == nil || res["outcome"] != OutcomeRolledBack {
		t.Fatalf("res %v err %v", res, err)
	}
	assertOnlyOriginal(t, e, orig)
}

func TestAFailedRollbackIsReportedAndBlocksTheEnvironment(t *testing.T) {
	e, orig := healthyEnvironment(t)
	e.registry[byDigest].AppCode = 500
	e.failIf = func(args []string, _ *fakeEngine) error {
		if args[0] == "start" && args[1] == orig.ID {
			return errors.New("container start failed: OCI runtime error")
		}
		return nil
	}
	dir := t.TempDir()
	res, err := refresh(t, e, dir, refreshParamsJSON(nil))
	if err == nil || res["outcome"] != OutcomeRollbackFailed || res["rollback"].(map[string]any)["ok"] != false {
		t.Fatalf("res %v err %v", res, err)
	}
	txn := activeJournal(t, dir)
	if txn == nil || txn.Stage != StageRollbackFailed || txn.Original.ID != orig.ID {
		t.Fatalf("journal %+v", txn)
	}
	if e.containers[orig.ID] == nil {
		t.Fatal("the original was removed after a failed rollback")
	}
	reg := Default(e, WithStateDir(dir))
	if _, err := reg["environment.ensure@1"](context.Background(), ensureParams(t, nil), &nopReporter{}); err == nil || !strings.Contains(err.Error(), "unresolved") {
		t.Fatalf("ensure ran over an unresolved refresh: %v", err)
	}
	health, err := reg["environment.health@1"](context.Background(), json.RawMessage(`{"container":"lifna-acme-main"}`), &nopReporter{})
	if err != nil || health["runner_transaction"] == nil {
		t.Fatalf("health does not show the open refresh: %v %v", health, err)
	}

	// A second refresh first retries the recovery and refuses to start another replacement.
	creates := strings.Count(strings.Join(e.calls, "\n"), "\ncreate ")
	res, err = refresh(t, e, dir, refreshParamsJSON(nil))
	if err == nil || res["outcome"] != OutcomeRecoveryPending || strings.Count(strings.Join(e.calls, "\n"), "\ncreate ") != creates {
		t.Fatalf("res %v err %v", res, err)
	}

	// Once the cause is fixed, recovery restores the original.
	e.failIf = nil
	RecoverRunnerTransactions(context.Background(), e, dir, func(string, string) {})
	assertOnlyOriginal(t, e, orig)
	if activeJournal(t, dir) != nil {
		t.Fatal("journal still open after recovery")
	}
}

func TestRecoveryAfterAnAgentRestartRollsBackAnUncommittedRefresh(t *testing.T) {
	e, orig := healthyEnvironment(t)
	dir := t.TempDir()
	st := newRunnerState(dir)
	img := newImage()
	e.images[img.ID] = img
	// The agent died after starting the replacement: the original is stopped under its rollback name.
	orig.Running, orig.Name = false, "lifna-acme-main--prev-0123456789ab"
	cand := &fakeContainer{ID: "b" + strings.Repeat("0", 63), Name: "lifna-acme-main", Image: img.ID, Labels: map[string]string{"lifna.site": "acme", "lifna.runner_txn": "0123456789ab"}, Running: true, Volume: orig.Volume, Network: orig.Network}
	e.containers[cand.ID] = cand
	txn := &runnerTxn{ID: "0123456789ab", Site: "acme", Container: "lifna-acme-main", Stage: StageValidating, TargetImageID: img.ID,
		Original:  txnOriginal{ID: orig.ID, ImageID: oldImage.ID, Running: true, RollbackName: orig.Name},
		Candidate: txnCandidate{ID: cand.ID, Name: "lifna-acme-main--next-0123456789ab"},
		Baseline:  baselineHealth{PHP: "8.3.20", Docroot: "/var/www/html/web", Drush: true}, Snapshot: &settingsSnapshot{Present: true, SHA256: "abc123", Mode: "444", DirMode: "555"},
		HealthTimeoutSeconds: 30}
	if err := st.save(txn); err != nil {
		t.Fatal(err)
	}
	RecoverRunnerTransactions(context.Background(), e, dir, func(string, string) {})
	if len(e.violations) > 0 {
		t.Fatal(e.violations)
	}
	assertOnlyOriginal(t, e, orig)
	if e.called("exec -u www-data "+orig.ID+" sh -c set -e\nf=\"$2/sites/default/settings.php\"; s=\"/var/www/html/.lifna-runner-$1\"; d=") < 0 {
		t.Fatalf("settings.php not checked against the snapshot: %v", e.calls)
	}
}

func TestRecoveryFinishesACommittedRefresh(t *testing.T) {
	e, orig := healthyEnvironment(t)
	dir := t.TempDir()
	img := newImage()
	e.images[img.ID] = img
	orig.Running, orig.Name = false, "lifna-acme-main--prev-0123456789ab"
	cand := &fakeContainer{ID: "b" + strings.Repeat("0", 63), Name: "lifna-acme-main", Image: img.ID, Labels: map[string]string{"lifna.site": "acme", "lifna.runner_txn": "0123456789ab"}, Running: true, Volume: orig.Volume, Network: orig.Network}
	e.containers[cand.ID] = cand
	txn := &runnerTxn{ID: "0123456789ab", Site: "acme", Container: "lifna-acme-main", Stage: StageCommitted,
		Original:  txnOriginal{ID: orig.ID, ImageID: oldImage.ID, Running: true, RollbackName: orig.Name},
		Candidate: txnCandidate{ID: cand.ID}}
	if err := newRunnerState(dir).save(txn); err != nil {
		t.Fatal(err)
	}
	RecoverRunnerTransactions(context.Background(), e, dir, func(string, string) {})
	if len(e.containers) != 1 || e.containers[cand.ID] == nil || !cand.Running {
		t.Fatalf("containers %v", e.containers)
	}
	if activeJournal(t, dir) != nil {
		t.Fatal("journal still open")
	}
}

func TestACleanupFailureAfterCommitKeepsTheHealthyReplacement(t *testing.T) {
	e, orig := healthyEnvironment(t)
	e.failIf = func(args []string, _ *fakeEngine) error {
		if args[0] == "rm" && args[len(args)-1] == orig.ID {
			return errors.New("device busy")
		}
		return nil
	}
	dir := t.TempDir()
	res, err := refresh(t, e, dir, refreshParamsJSON(nil))
	if err != nil || res["outcome"] != OutcomeUpdated || res["cleanup_error"] == nil {
		t.Fatalf("res %v err %v", res, err)
	}
	if len(e.containers) != 2 || e.containers[orig.ID].Running {
		t.Fatalf("containers %v", e.containers)
	}
	txn := activeJournal(t, dir)
	if txn == nil || txn.Stage != StageCommitted || txn.unresolved() {
		t.Fatalf("journal %+v", txn)
	}
	// A committed refresh with cleanup outstanding doesn't block the environment.
	if err := newRunnerState(dir).guard("lifna-acme-main"); err != nil {
		t.Fatal(err)
	}
	e.failIf = nil
	RecoverRunnerTransactions(context.Background(), e, dir, func(string, string) {})
	if len(e.containers) != 1 || activeJournal(t, dir) != nil {
		t.Fatalf("cleanup not retried: %v", e.containers)
	}
}

func TestReconcileMarksRefreshContainersAsTransient(t *testing.T) {
	d := fakeDocker{"ps {{json .}}": `{"Names":"lifna-acme-main","State":"running","Status":"Up","Labels":"lifna.site=acme"}
{"Names":"lifna-acme-main--prev-0123456789ab","State":"exited","Status":"Exited","Labels":"lifna.site=acme"}
{"Names":"lifna-acme-main--next-0123456789ab","State":"created","Status":"Created","Labels":"lifna.site=acme,lifna.runner_txn=0123456789ab"}`}
	res, err := Default(d)["pod.reconcile@1"](context.Background(), nil, &nopReporter{})
	if err != nil {
		t.Fatal(err)
	}
	got := res["containers"].([]containerSummary)
	if got[0].Transient || !got[1].Transient || got[1].Role != "runner-rollback" || !got[2].Transient || got[2].Role != "runner-candidate" {
		t.Fatalf("%+v", got)
	}
}

func TestRefreshRefusesUnsafeParams(t *testing.T) {
	cases := map[string]func(map[string]any){
		"other site container": func(p map[string]any) { p["container"] = "lifna-other-main" },
		"rollback name":        func(p map[string]any) { p["container"] = "lifna-acme-main--prev-0123456789ab" },
		"foreign volume":       func(p map[string]any) { p["volume"] = "lifna-other-data" },
		"shared network":       func(p map[string]any) { p["network"] = "lifna-net" },
		"flag as image":        func(p map[string]any) { p["image"] = "--privileged" },
		"bad host":             func(p map[string]any) { p["host"] = "a b" },
		"bad php":              func(p map[string]any) { p["minimum_php"] = "8.3" },
	}
	for name, mutate := range cases {
		e, _ := healthyEnvironment(t)
		if _, err := refresh(t, e, t.TempDir(), refreshParamsJSON(mutate)); err == nil {
			t.Errorf("%s: accepted", name)
		}
		if len(e.calls) > 0 {
			t.Errorf("%s: ran docker before validating: %v", name, e.calls)
		}
	}
}

func TestRefreshIsOnlyAdvertisedWithAJournal(t *testing.T) {
	if _, ok := Default(fakeDocker{})[RefreshRunnerCapability]; ok {
		t.Fatal("advertised without somewhere to journal")
	}
	for _, c := range []string{RefreshRunnerCapability, RefreshRunnerGitCapability} {
		if _, ok := Default(fakeDocker{}, WithStateDir(t.TempDir()))[c]; !ok {
			t.Fatalf("%s not advertised", c)
		}
	}
	if _, ok := Default(fakeDocker{})[RefreshRunnerGitCapability]; ok {
		t.Fatal("@2 advertised without somewhere to journal")
	}
}

func TestAcceptableAppResponses(t *testing.T) {
	cases := []struct {
		code     int
		location string
		baseline int
		ok       bool
	}{
		{200, "", 0, true},
		{302, "https://acme.example.com/user/login", 0, true},
		{301, "https://www.acme.example.com/", 0, true},
		{302, "https://acme.example.com/core/install.php", 0, false},
		{302, "/update.php", 0, false},
		{403, "", 0, false},
		{403, "", 403, true},
		{500, "", 0, false},
		{0, "", 0, false},
	}
	for _, c := range cases {
		if got := acceptableApp(c.code, c.location, c.baseline); got != c.ok {
			t.Errorf("%d %s baseline %d: got %v", c.code, c.location, c.baseline, got)
		}
	}
}

func TestJournalWritesAreAtomicAndLocksExclusive(t *testing.T) {
	st := newRunnerState(t.TempDir())
	unlock, err := st.lock("lifna-acme-main")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.lock("lifna-acme-main"); err == nil {
		t.Fatal("second lock granted")
	}
	unlock()
	if _, err := st.lock("lifna-acme-main"); err != nil {
		t.Fatal(err)
	}
	if err := st.save(&runnerTxn{ID: "x", Container: "lifna-acme-main", Stage: StagePrepared, StartedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	left, _ := filepath.Glob(filepath.Join(st.dir, ".journal-*"))
	if len(left) != 0 {
		t.Fatalf("temp files left: %v", left)
	}
}

func TestRefreshRefusesAJobTimeoutWithNoRoomForRollback(t *testing.T) {
	e, orig := healthyEnvironment(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	res, err := refreshCtx(ctx, t, e, t.TempDir(), refreshParamsJSON(func(p map[string]any) { p["rollback_timeout_seconds"] = 600 }))
	if err == nil || res["outcome"] != OutcomePreflightFailed || res["failed_stage"] != "deadline" {
		t.Fatalf("res %v err %v", res, err)
	}
	assertNotMutated(t, e, orig)
}

func TestForwardContextKeepsTheRollbackBudget(t *testing.T) {
	parent, cancel := context.WithTimeout(context.Background(), 32*time.Minute)
	defer cancel()
	fwd, stop, err := forwardContext(parent, 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	pd, _ := parent.Deadline()
	fd, ok := fwd.Deadline()
	if !ok || pd.Sub(fd) != 10*time.Minute {
		t.Fatalf("forward deadline %v, job deadline %v", fd, pd)
	}
	if _, stop2, err := forwardContext(context.Background(), 10*time.Minute); err != nil {
		t.Fatal(err)
	} else {
		stop2()
	}
}

// withoutMirror turns the healthy environment into one created before its site had a repository.
func withoutMirror(orig *fakeContainer) {
	orig.Mirror = ""
	env := []string{}
	for _, kv := range orig.Env {
		if !strings.HasPrefix(kv, "LIFNA_GIT_") {
			env = append(env, kv)
		}
	}
	orig.Env = env
}

func gitParams(p map[string]any) {
	p["git"] = map[string]any{"mirror_volume": "lifna-acme-main-7-git", "url": "https://github.com/acme/site.git", "branch": "main"}
}

func TestRefreshAddsTheGitMirrorToACurrentRunnerWithoutDowntimeBeforeItIsHealthy(t *testing.T) {
	e, orig := healthyEnvironment(t)
	withoutMirror(orig)
	img := newImage()
	e.images[img.ID] = img
	e.refs[byDigest] = img.ID
	orig.Image = img.ID
	dir := t.TempDir()
	h := Default(e, WithStateDir(dir))[RefreshRunnerGitCapability]
	if h == nil {
		t.Fatal("refresh-runner@2 not advertised")
	}
	res, err := h(context.Background(), refreshParamsJSON(gitParams), &nopReporter{})
	if err != nil || res["outcome"] != OutcomeUpdated || res["adds_git_mirror"] != true {
		t.Fatalf("res %v err %v", res, err)
	}
	if len(e.containers) != 1 {
		t.Fatalf("expected one container, got %v", e.containers)
	}
	for _, c := range e.containers {
		if c.ID == orig.ID || c.Mirror != "lifna-acme-main-7-git" || c.Volume != orig.Volume || !c.Running {
			t.Fatalf("replacement %+v", c)
		}
		env := strings.Join(c.Env, "\n")
		for _, want := range []string{"LIFNA_GIT_MIRROR=" + MirrorPath, "LIFNA_GIT_URL=https://github.com/acme/site.git", "LIFNA_GIT_BRANCH=main", "STRIPE_KEY=sk_live_secret"} {
			if !strings.Contains(env, want) {
				t.Fatalf("env missing %s: %v", want, c.Env)
			}
		}
	}
	// The original keeps serving until its replacement exists; it is only stopped after the create.
	if create, stop := e.called("create "), e.called("stop "); create < 0 || stop < create {
		t.Fatalf("expected create before stop: %v", e.calls)
	}
}

func TestRefreshThatAddsTheMirrorPutsTheOriginalBackWhenTheReplacementIsUnhealthy(t *testing.T) {
	e, orig := healthyEnvironment(t)
	withoutMirror(orig)
	e.registry[byDigest].AppCode = 500
	dir := t.TempDir()
	res, err := refresh(t, e, dir, refreshParamsJSON(gitParams))
	assertRolledBack(t, e, orig, dir, res, err, "health_app")
	if orig.Mirror != "" {
		t.Fatalf("the original was changed: %+v", orig)
	}
}

func TestRefreshRefusesToSwapOneGitMirrorForAnother(t *testing.T) {
	e, orig := healthyEnvironment(t)
	res, err := refresh(t, e, t.TempDir(), refreshParamsJSON(func(p map[string]any) {
		p["git"] = map[string]any{"mirror_volume": "lifna-acme-main-8-git", "url": "https://github.com/acme/site.git", "branch": "main"}
	}))
	if err == nil || res["failed_stage"] != "validate_layout" {
		t.Fatalf("res %v err %v", res, err)
	}
	assertOnlyOriginal(t, e, orig)
}

func TestRefreshRefusesAGitMirrorForAnotherSite(t *testing.T) {
	e, orig := healthyEnvironment(t)
	_, err := refresh(t, e, t.TempDir(), refreshParamsJSON(func(p map[string]any) {
		p["git"] = map[string]any{"mirror_volume": "lifna-other-main-git", "url": "https://github.com/acme/site.git", "branch": "main"}
	}))
	if err == nil {
		t.Fatal("accepted another site's mirror")
	}
	assertOnlyOriginal(t, e, orig)
}
