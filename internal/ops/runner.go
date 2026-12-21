package ops

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// RefreshRunnerCapability replaces only an environment's runner container, transactionally:
// the new image is pulled and checked first, the old container is kept stopped under another
// name while the new one starts, and anything that fails after the switch puts the old one back.
const RefreshRunnerCapability = "environment.refresh-runner@1"

// RefreshRunnerGitCapability is the same refresh, which also accepts params.git to mount a site's git
// mirror on the replacement. Core uses it to connect a repository without taking the site down: the
// original keeps serving until the replacement passes its health checks, and comes back if it doesn't.
const RefreshRunnerGitCapability = "environment.refresh-runner@2"

// Outcomes of a runner refresh, shared with Core.
const (
	OutcomeAlreadyCurrent  = "already_current"
	OutcomeUpdated         = "updated"
	OutcomePreflightFailed = "preflight_failed"
	OutcomeRolledBack      = "rolled_back"
	OutcomeRollbackFailed  = "rollback_failed"
	OutcomeRecoveryPending = "recovery_pending"
)

// Journal stages. A stage is written before the step it names runs, so after a crash recovery
// knows the furthest step that may have happened. Every stage before StageCommitted rolls back.
const (
	StagePrepared          = "prepared"
	StageCreatingCandidate = "creating_candidate"
	StageStoppingOriginal  = "stopping_original"
	StageRenamingOriginal  = "renaming_original"
	StageRenamingCandidate = "renaming_candidate"
	StageStartingCandidate = "starting_candidate"
	StageValidating        = "validating"
	StageCommitted         = "committed"
	StageRollingBack       = "rolling_back"
	StageRolledBack        = "rolled_back"
	StageRollbackFailed    = "rollback_failed"
	StageAborted           = "aborted"
	StageCompleted         = "completed"
)

// HeartbeatInterval keeps Core's lease on the job alive through long pulls and health waits.
var HeartbeatInterval = 30 * time.Second

var (
	hostName    = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)
	badRedirect = regexp.MustCompile(`(?i)/(core/)?(install|update|authorize)\.php|/maintenance`)
	txnSuffix   = regexp.MustCompile(`--(next|prev)-[a-f0-9]{12}$`)
)

type refreshParams struct {
	Site                   string `json:"site"`
	Container              string `json:"container"`
	Volume                 string `json:"volume"`
	Network                string `json:"network"`
	Image                  string `json:"image"`
	PHPVersion             string `json:"php_version"`
	MinimumPHP             string `json:"minimum_php"`
	Host                   string `json:"host"`
	RouteHost              string `json:"route_host"`
	RequireDigest          bool   `json:"require_digest"`
	HealthTimeoutSeconds   int    `json:"health_timeout_seconds"`
	StableSeconds          *int   `json:"stable_seconds"`
	RollbackTimeoutSeconds int    `json:"rollback_timeout_seconds"`
	StopTimeoutSeconds     int    `json:"stop_timeout_seconds"`
	// Git, when set, mounts this mirror on the replacement (environment.refresh-runner@2 only).
	Git *gitSpec `json:"git,omitempty"`
}

func (p *refreshParams) validate() error {
	if !siteSlug.MatchString(p.Site) {
		return errors.New("params.site is not a valid site slug")
	}
	if !containerName.MatchString(p.Container) || !strings.HasPrefix(p.Container, "lifna-"+p.Site+"-") || txnSuffix.MatchString(p.Container) {
		return fmt.Errorf("params.container must be lifna-%s-<env>", p.Site)
	}
	if !volumeName.MatchString(p.Volume) || !strings.HasPrefix(p.Volume, "lifna-"+p.Site+"-") {
		return fmt.Errorf("params.volume must start with lifna-%s-", p.Site)
	}
	if p.Network == "" {
		p.Network = "lifna-" + p.Site + "-net"
	}
	if p.Network != "lifna-"+p.Site+"-net" {
		return fmt.Errorf("params.network must be lifna-%s-net", p.Site)
	}
	if !imageRef.MatchString(p.Image) {
		return errors.New("params.image is not a valid image reference")
	}
	if p.RequireDigest {
		if _, _, ok := splitDigest(p.Image); !ok {
			return errors.New("params.image must be pinned by digest for a security refresh")
		}
	}
	if p.PHPVersion != "" && !phpMinor.MatchString(p.PHPVersion) {
		return errors.New("params.php_version must look like 8.3")
	}
	if p.MinimumPHP != "" && !phpPatch.MatchString(p.MinimumPHP) {
		return errors.New("params.minimum_php must look like 8.3.31")
	}
	for _, h := range []string{p.Host, p.RouteHost} {
		if h != "" && (len(h) > 253 || !hostName.MatchString(h)) {
			return errors.New("params.host and params.route_host must be hostnames")
		}
	}
	if p.Git != nil {
		if err := p.Git.validate(p.Site); err != nil {
			return err
		}
	}
	p.HealthTimeoutSeconds = clamp(p.HealthTimeoutSeconds, 300, 1, 1800)
	stable := 15
	if p.StableSeconds != nil {
		stable = max(0, min(300, *p.StableSeconds))
	}
	p.StableSeconds = &stable
	p.RollbackTimeoutSeconds = clamp(p.RollbackTimeoutSeconds, 600, 60, 1800)
	p.StopTimeoutSeconds = clamp(p.StopTimeoutSeconds, 30, 1, 300)
	return nil
}

func clamp(v, def, lo, hi int) int {
	if v == 0 {
		return def
	}
	return max(lo, min(hi, v))
}

type containerInfo struct {
	ID           string `json:"Id"`
	Name         string `json:"Name"`
	Image        string `json:"Image"`
	RestartCount int    `json:"RestartCount"`
	State        struct {
		Status     string `json:"Status"`
		Running    bool   `json:"Running"`
		Restarting bool   `json:"Restarting"`
		Health     *struct {
			Status string `json:"Status"`
		} `json:"Health"`
	} `json:"State"`
	Config struct {
		Image  string            `json:"Image"`
		Env    []string          `json:"Env"`
		Labels map[string]string `json:"Labels"`
	} `json:"Config"`
	HostConfig struct {
		NetworkMode   string `json:"NetworkMode"`
		RestartPolicy struct {
			Name string `json:"Name"`
		} `json:"RestartPolicy"`
		Memory     int64  `json:"Memory"`
		MemorySwap int64  `json:"MemorySwap"`
		PidsLimit  *int64 `json:"PidsLimit"`
	} `json:"HostConfig"`
	Mounts []struct {
		Type        string `json:"Type"`
		Name        string `json:"Name"`
		Destination string `json:"Destination"`
		RW          bool   `json:"RW"`
	} `json:"Mounts"`
	NetworkSettings struct {
		Networks map[string]json.RawMessage `json:"Networks"`
	} `json:"NetworkSettings"`
}

func (c containerInfo) name() string { return strings.TrimPrefix(c.Name, "/") }

// inspectContainer returns exists=false only when Docker says there is no such container.
func inspectContainer(ctx context.Context, d Docker, ref string) (containerInfo, bool, error) {
	var info containerInfo
	out, err := d.Run(ctx, "inspect", "--type", "container", "--format", "{{json .}}", ref)
	if err != nil {
		if isNoSuch(err) {
			return info, false, nil
		}
		return info, false, err
	}
	if err := json.Unmarshal(out, &info); err != nil || info.ID == "" {
		return info, false, fmt.Errorf("docker inspect %s: unreadable output", ref)
	}
	return info, true, nil
}

// cloneSpec turns the running container back into the spec environment.ensure would have
// used, and runs the same validation. Anything ensure would not have created is drift, and
// the refresh stops before touching the environment rather than guess.
func cloneSpec(c containerInfo, imageDefaults []string, p *refreshParams) (*envSpec, error) {
	drift := func(format string, a ...any) error {
		return fmt.Errorf("%s has drifted from what Lifna created ("+format+"); recreate it with a normal deploy instead", append([]any{p.Container}, a...)...)
	}
	if c.name() != p.Container {
		return nil, drift("its name is %s", c.name())
	}
	if c.Config.Labels["lifna.site"] != p.Site {
		return nil, fmt.Errorf("%s is not a Lifna container for site %s", p.Container, p.Site)
	}
	if c.HostConfig.RestartPolicy.Name != "unless-stopped" {
		return nil, drift("restart policy %q", c.HostConfig.RestartPolicy.Name)
	}
	if c.HostConfig.NetworkMode != p.Network || len(c.NetworkSettings.Networks) != 1 || c.NetworkSettings.Networks[p.Network] == nil {
		return nil, drift("it is not on %s alone", p.Network)
	}
	s := &envSpec{Site: p.Site, Container: p.Container, Volume: p.Volume, Network: p.Network, Image: p.Image, Labels: map[string]string{}, Env: map[string]string{}, Limits: &limitsSpec{}}
	mirror := ""
	sawVolume := false
	for _, m := range c.Mounts {
		switch {
		case m.Type == "volume" && m.Destination == "/var/www/html" && m.Name == p.Volume && m.RW:
			sawVolume = true
		case m.Type == "volume" && m.Destination == MirrorPath && !m.RW && validMirrorVolume(m.Name, p.Site):
			mirror = m.Name
		default:
			return nil, drift("unexpected mount at %s", m.Destination)
		}
	}
	if !sawVolume {
		return nil, drift("it does not mount %s at /var/www/html", p.Volume)
	}
	for k, v := range c.Config.Labels {
		if k == "lifna.runner_txn" {
			continue
		}
		s.Labels[k] = v
	}
	// The image's own defaults (PHP_VERSION, PATH and so on) are left to the new image.
	defaults := map[string]bool{}
	for _, kv := range imageDefaults {
		defaults[kv] = true
	}
	for _, kv := range c.Config.Env {
		if defaults[kv] {
			continue
		}
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			return nil, drift("environment entry without a value")
		}
		s.Env[k] = v
	}
	if mirror != "" {
		s.Git = &gitSpec{MirrorVolume: mirror, URL: s.Env["LIFNA_GIT_URL"], Branch: s.Env["LIFNA_GIT_BRANCH"]}
		if s.Env["LIFNA_GIT_MIRROR"] != MirrorPath {
			return nil, drift("the git mirror is mounted but LIFNA_GIT_MIRROR is %q", s.Env["LIFNA_GIT_MIRROR"])
		}
		delete(s.Env, "LIFNA_GIT_MIRROR")
		delete(s.Env, "LIFNA_GIT_URL")
		delete(s.Env, "LIFNA_GIT_BRANCH")
	}
	if c.HostConfig.PidsLimit != nil {
		s.Limits.Pids = int(*c.HostConfig.PidsLimit)
	}
	if mem := c.HostConfig.Memory; mem > 0 {
		if c.HostConfig.MemorySwap != mem {
			return nil, drift("memory swap differs from the memory cap")
		}
		switch {
		case mem%(1<<20) == 0:
			s.Limits.Memory = strconv.FormatInt(mem>>20, 10) + "m"
		case mem%(1<<10) == 0:
			s.Limits.Memory = strconv.FormatInt(mem>>10, 10) + "k"
		default:
			return nil, drift("memory cap of %d bytes", mem)
		}
	}
	if err := s.validate(true); err != nil {
		return nil, drift("%v", err)
	}
	return s, nil
}

// runnerTxn is the journal of one refresh, kept on disk so a crash or an agent restart can
// finish or undo it from the container IDs it recorded.
type runnerTxn struct {
	ID                   string            `json:"id"`
	Site                 string            `json:"site"`
	Container            string            `json:"container"`
	Network              string            `json:"network"`
	Volume               string            `json:"volume"`
	Stage                string            `json:"stage"`
	Outcome              string            `json:"outcome,omitempty"`
	Error                string            `json:"error,omitempty"`
	FailedStage          string            `json:"failed_stage,omitempty"`
	TargetRef            string            `json:"target_ref"`
	TargetImageID        string            `json:"target_image_id"`
	TargetPHP            string            `json:"target_php"`
	Original             txnOriginal       `json:"original"`
	Candidate            txnCandidate      `json:"candidate"`
	Baseline             baselineHealth    `json:"baseline"`
	Snapshot             *settingsSnapshot `json:"snapshot,omitempty"`
	Host                 string            `json:"host,omitempty"`
	RouteHost            string            `json:"route_host,omitempty"`
	HealthTimeoutSeconds int               `json:"health_timeout_seconds"`
	StableSeconds        int               `json:"stable_seconds"`
	CleanupError         string            `json:"cleanup_error,omitempty"`
	StartedAt            time.Time         `json:"started_at"`
	UpdatedAt            time.Time         `json:"updated_at"`
}

type txnOriginal struct {
	ID           string `json:"id"`
	ImageID      string `json:"image_id"`
	ImageRef     string `json:"image_ref"`
	Running      bool   `json:"running"`
	RollbackName string `json:"rollback_name"`
}

type txnCandidate struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type baselineHealth struct {
	PHP       string `json:"php"`
	Docroot   string `json:"docroot"`
	AppStatus int    `json:"app_status"`
	Drush     bool   `json:"drush"`
	Route     bool   `json:"route"`
}

type settingsSnapshot struct {
	Present bool   `json:"present"`
	SHA256  string `json:"sha256,omitempty"`
	Mode    string `json:"mode,omitempty"`
	DirMode string `json:"dir_mode,omitempty"`
}

// unresolved transactions block every other lifecycle operation on the environment.
func (t *runnerTxn) unresolved() bool {
	switch t.Stage {
	case StageCommitted, StageRolledBack, StageAborted, StageCompleted:
		return false
	}
	return true
}

func newTxnID() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// healthWant is what a runtime must show before it counts as serving the site.
type healthWant struct {
	ImageID   string
	PHP       string
	Host      string
	RouteHost string
	Drush     bool
	AppStatus int
}

type healthReport struct {
	PHP          string `json:"php"`
	Docroot      string `json:"docroot"`
	AppStatus    int    `json:"app_status"`
	Drush        bool   `json:"drush"`
	Route        bool   `json:"route"`
	RestartCount int    `json:"restart_count"`
	DockerHealth string `json:"docker_health"`
}

func (h healthReport) asMap() map[string]any {
	return map[string]any{"php": h.PHP, "docroot": h.Docroot, "app_status": h.AppStatus, "drush": h.Drush, "route": h.Route, "docker_health": h.DockerHealth}
}

// RouteProbe asks the Pod's router for the site over loopback. Certificate checks are off
// because a certificate can still be issuing; this only proves the route reaches the site.
var RouteProbe = func(ctx context.Context, host string) (int, string, error) {
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "tcp", "127.0.0.1:443")
		},
		TLSClientConfig: &tls.Config{ServerName: host, InsecureSkipVerify: true}, //nolint:gosec // see above
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+host+"/", nil)
	if err != nil {
		return 0, "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	return resp.StatusCode, resp.Header.Get("Location"), nil
}

// acceptableApp allows a site's own redirects but not one to the installer, update.php or a
// maintenance page; 401/403 pass only when the site answered the same before the refresh.
func acceptableApp(code int, location string, baseline int) bool {
	switch {
	case code >= 200 && code < 300:
		return true
	case code == 301 || code == 302 || code == 303 || code == 307 || code == 308:
		return !badRedirect.MatchString(location)
	case (code == 401 || code == 403) && code == baseline:
		return true
	}
	return false
}

func execOut(ctx context.Context, d Docker, args ...string) (string, error) {
	res, err := d.Exec(ctx, nil, args...)
	if err != nil {
		return "", err
	}
	if res.ExitCode != 0 {
		return "", fmt.Errorf("exit %d: %s", res.ExitCode, strings.TrimSpace(truncate(string(res.Stderr))))
	}
	return strings.TrimSpace(string(res.Stdout)), nil
}

func appStatus(ctx context.Context, d Docker, id, host string) (int, string, error) {
	args := []string{"exec", id, "curl", "-sS", "-o", "/dev/null", "--max-time", "20", "-H", "X-Forwarded-Proto: https"}
	if host != "" {
		args = append(args, "-H", "Host: "+host)
	}
	out, err := execOut(ctx, d, append(args, "-w", "%{http_code} %{redirect_url}", "http://localhost/")...)
	if err != nil {
		return 0, "", err
	}
	code, location, _ := strings.Cut(out, " ")
	n, _ := strconv.Atoi(code)
	return n, strings.TrimSpace(location), nil
}

func drushBoots(ctx context.Context, d Docker, id string) bool {
	out, err := execOut(ctx, d, "exec", "-u", "www-data", "-w", "/var/www/html", id, "vendor/bin/drush", "status", "--field=bootstrap")
	return err == nil && strings.Contains(out, "Successful")
}

// checkOnce runs every check once and names the first that fails. Docker's running state and
// the static lifna-healthz file only prove Apache is up; the app and Drush checks prove Drupal.
func checkOnce(ctx context.Context, d Docker, id string, want healthWant) (healthReport, string, error) {
	var rep healthReport
	c, exists, err := inspectContainer(ctx, d, id)
	if err != nil {
		return rep, "inspect", err
	}
	if !exists {
		return rep, "inspect", errNoContainer
	}
	rep.RestartCount = c.RestartCount
	if !c.State.Running || c.State.Restarting {
		return rep, "running", fmt.Errorf("container is %s", c.State.Status)
	}
	if want.ImageID != "" && c.Image != want.ImageID {
		return rep, "image", fmt.Errorf("container runs image %s, not %s", c.Image, want.ImageID)
	}
	if c.State.Health != nil {
		rep.DockerHealth = c.State.Health.Status
		if rep.DockerHealth != "healthy" {
			return rep, "docker_health", fmt.Errorf("the Docker health check reports %s", rep.DockerHealth)
		}
	}
	php, err := execOut(ctx, d, "exec", id, "php", "-r", "echo PHP_VERSION;")
	if err != nil {
		return rep, "php", fmt.Errorf("php did not run: %w", err)
	}
	rep.PHP = php
	if want.PHP != "" && php != want.PHP {
		return rep, "php", fmt.Errorf("PHP %s is running, expected %s", php, want.PHP)
	}
	root, err := execOut(ctx, d, "exec", id, "sh", "-c", docrootProbe)
	if err != nil || !docrootPath.MatchString(root) || strings.Contains(root, "..") {
		return rep, "docroot", errors.New("no Drupal document root")
	}
	rep.Docroot = root
	if out, err := execOut(ctx, d, "exec", id, "curl", "-sS", "-o", "/dev/null", "--max-time", "10", "-w", "%{http_code}", "http://localhost/lifna-healthz"); err != nil || out != "200" {
		return rep, "apache", fmt.Errorf("the web server did not answer lifna-healthz (%s)", out)
	}
	code, location, err := appStatus(ctx, d, id, want.Host)
	rep.AppStatus = code
	if err != nil {
		return rep, "app", fmt.Errorf("the site did not answer: %w", err)
	}
	if !acceptableApp(code, location, want.AppStatus) {
		return rep, "app", fmt.Errorf("the site answered %d %s", code, location)
	}
	if want.Drush {
		if !drushBoots(ctx, d, id) {
			return rep, "drush", errors.New("drush could not bootstrap Drupal")
		}
		rep.Drush = true
	}
	if want.RouteHost != "" {
		code, location, err := RouteProbe(ctx, want.RouteHost)
		if err != nil || !acceptableApp(code, location, want.AppStatus) {
			return rep, "route", fmt.Errorf("the router did not reach the site (%d %v)", code, err)
		}
		rep.Route = true
	}
	return rep, "", nil
}

// waitHealthy retries checkOnce until it passes or timeout, then makes sure the container stays
// up for stable more and has not restarted, so a crash loop that passes once is not accepted.
func waitHealthy(ctx context.Context, d Docker, id string, want healthWant, timeout, stable time.Duration) (healthReport, string, error) {
	deadline := time.Now().Add(timeout)
	for {
		rep, failed, err := checkOnce(ctx, d, id, want)
		if err == nil {
			if stable > 0 {
				select {
				case <-ctx.Done():
					return rep, "stable", ctx.Err()
				case <-time.After(stable):
				}
			}
			c, exists, ierr := inspectContainer(ctx, d, id)
			switch {
			case ierr != nil:
				failed, err = "stable", ierr
			case !exists || !c.State.Running || c.State.Restarting:
				failed, err = "stable", errors.New("container stopped after passing its checks")
			case c.RestartCount != rep.RestartCount:
				failed, err = "stable", fmt.Errorf("container restarted %d times while being checked", c.RestartCount-rep.RestartCount)
			case want.ImageID != "" && c.Image != want.ImageID:
				failed, err = "stable", errors.New("container image changed while being checked")
			default:
				return rep, "", nil
			}
		}
		if errors.Is(err, errNoContainer) || time.Now().After(deadline) || ctx.Err() != nil {
			return rep, failed, err
		}
		if serr := sleep(ctx); serr != nil {
			return rep, failed, err
		}
	}
}

const snapshotScript = `set -e
f="$2/sites/default/settings.php"; s="/var/www/html/.lifna-runner-$1"
mkdir -p "$s"; chmod 700 "$s"
: > /var/www/html/.lifna-runner-refresh
if [ -f "$f" ]; then cp -p "$f" "$s/settings.php"; printf '%s %s %s' "$(sha256sum "$f" | cut -d' ' -f1)" "$(stat -c %a "$f")" "$(stat -c %a "$(dirname "$f")")"; else printf absent; fi`

const restoreScript = `set -e
f="$2/sites/default/settings.php"; s="/var/www/html/.lifna-runner-$1"; d="$(dirname "$f")"
[ -f "$s/settings.php" ] || { echo missing; exit 3; }
if [ -f "$f" ] && [ "$(sha256sum "$f" | cut -d' ' -f1)" = "$3" ] && [ "$(stat -c %a "$f")" = "$4" ]; then echo unchanged; exit 0; fi
chmod u+w "$d"; [ -f "$f" ] && chmod u+w "$f"; cp -p "$s/settings.php" "$f"; chmod "$4" "$f"; chmod "$5" "$d"; echo restored`

const cleanupScript = `rm -rf "/var/www/html/.lifna-runner-$1"; rm -f /var/www/html/.lifna-runner-refresh`

// refresher runs one transaction. Its methods report progress and keep the journal current.
type refresher struct {
	d    Docker
	st   *runnerState
	r    Reporter
	t    *runnerTxn
	p    *refreshParams
	beat *heartbeat
}

func (x *refresher) stage(stage string, percent int) error {
	x.t.Stage = stage
	x.beat.set("runner: "+stage, percent)
	x.r.Log("info", "runner refresh "+x.t.ID+": "+stage)
	return x.st.save(x.t)
}

type heartbeat struct {
	mu      sync.Mutex
	step    string
	percent int
	r       Reporter
}

func (h *heartbeat) set(step string, percent int) {
	h.mu.Lock()
	h.step, h.percent = step, percent
	h.mu.Unlock()
	h.r.Progress(step, percent)
}

func (h *heartbeat) run(ctx context.Context, every time.Duration) {
	if every <= 0 {
		return
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			h.mu.Lock()
			step, percent := h.step, h.percent
			h.mu.Unlock()
			h.r.Progress(step, percent)
		}
	}
}

func environmentRefreshRunner(d Docker, st *runnerState) Handler {
	return func(ctx context.Context, raw json.RawMessage, r Reporter) (map[string]any, error) {
		var p refreshParams
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, fmt.Errorf("params: %w", err)
		}
		if err := p.validate(); err != nil {
			return nil, err
		}
		res := map[string]any{"outcome": OutcomePreflightFailed, "requested_image": p.Image}
		if _, digest, ok := splitDigest(p.Image); ok {
			res["requested_digest"] = digest
		}
		fail := func(stage string, err error) (map[string]any, error) {
			res["failed_stage"] = stage
			res["error"] = err.Error()
			r.Log("error", "runner refresh failed at "+stage+": "+err.Error())
			return res, err
		}

		// Keep the rollback budget out of the forward path, so a rollback still
		// finishes before the job deadline and Core reads a real outcome.
		ctx, cancelFwd, err := forwardContext(ctx, time.Duration(p.RollbackTimeoutSeconds)*time.Second)
		if err != nil {
			return fail("deadline", err)
		}
		defer cancelFwd()

		unlock, err := st.lock(p.Container)
		if err != nil {
			return fail("lock", err)
		}
		defer unlock()

		beat := &heartbeat{r: r}
		beatCtx, stopBeat := context.WithCancel(ctx)
		defer stopBeat()
		go beat.run(beatCtx, HeartbeatInterval)

		// Never start a second replacement over an unfinished one: finish or undo it first.
		if prev, err := st.load(p.Container); err != nil {
			res["outcome"] = OutcomeRecoveryPending
			return fail("journal", err)
		} else if prev != nil {
			beat.set("runner: recover previous refresh", 2)
			recoverTxn(ctx, d, st, prev, r)
			if prev.unresolved() {
				res["outcome"] = OutcomeRecoveryPending
				res["transaction_id"] = prev.ID
				return fail("recover_previous", fmt.Errorf("an earlier runner refresh (%s) is unresolved at stage %s: %s", prev.ID, prev.Stage, prev.Error))
			}
		}

		beat.set("runner: prepare image", 5)
		img, err := prepareImage(ctx, d, p.Image, false, r)
		if err != nil {
			return fail("prepare_image", err)
		}
		res["target_image_id"] = img.ID
		res["platform"] = img.Platform
		if img.RepoDigest != "" {
			res["verified_digest"] = img.RepoDigest
		}

		txn := newTxnID()
		beat.set("runner: verify PHP", 15)
		php, err := probePHP(ctx, d, img, "lifna-probe-"+txn)
		if err != nil {
			return fail("verify_php", err)
		}
		res["php_version"] = php
		if err := checkPHP(php, p.PHPVersion, p.MinimumPHP); err != nil {
			return fail("verify_php", err)
		}

		beat.set("runner: inspect environment", 20)
		orig, exists, err := inspectContainer(ctx, d, p.Container)
		if err != nil {
			return fail("inspect_original", err)
		}
		if !exists {
			return fail("inspect_original", fmt.Errorf("%s does not exist on this Pod; create the environment first", p.Container))
		}
		if orig.Config.Labels["lifna.site"] != p.Site {
			return fail("inspect_original", fmt.Errorf("%s is not a Lifna container for site %s", p.Container, p.Site))
		}
		res["previous_image_id"] = orig.Image
		res["previous_image_ref"] = orig.Config.Image
		origImage, exists, err := inspectImage(ctx, d, orig.Image)
		if err != nil || !exists {
			return fail("inspect_original", fmt.Errorf("could not read the image %s currently runs: %v", p.Container, err))
		}
		spec, err := cloneSpec(orig, origImage.Config.Env, &p)
		if err != nil {
			return fail("validate_layout", err)
		}
		addsMirror := false
		if p.Git != nil {
			if spec.Git != nil && spec.Git.MirrorVolume != p.Git.MirrorVolume {
				return fail("validate_layout", fmt.Errorf("%s already mounts the git mirror %s, not %s", p.Container, spec.Git.MirrorVolume, p.Git.MirrorVolume))
			}
			addsMirror = spec.Git == nil
			spec.Git = p.Git
			res["adds_git_mirror"] = addsMirror
		}
		if !orig.State.Running {
			return fail("validate_original", fmt.Errorf("%s is %s; start the environment before refreshing its runner", p.Container, orig.State.Status))
		}

		beat.set("runner: check current health", 25)
		base, err := baseline(ctx, d, orig.ID, &p)
		if err != nil {
			return fail("baseline_health", err)
		}
		res["baseline"] = base

		if orig.Image == img.ID && !addsMirror {
			res["outcome"] = OutcomeAlreadyCurrent
			res["resulting_image_id"] = orig.Image
			if base.PHP != php {
				return fail("verify_current", fmt.Errorf("the container runs PHP %s, the image %s", base.PHP, php))
			}
			r.Log("info", p.Container+" already runs "+img.ID)
			return res, nil
		}

		t := &runnerTxn{
			ID: txn, Site: p.Site, Container: p.Container, Network: p.Network, Volume: p.Volume,
			TargetRef: img.Ref, TargetImageID: img.ID, TargetPHP: php,
			Original:  txnOriginal{ID: orig.ID, ImageID: orig.Image, ImageRef: orig.Config.Image, Running: true, RollbackName: p.Container + "--prev-" + txn},
			Candidate: txnCandidate{Name: p.Container + "--next-" + txn},
			Baseline:  base, Host: p.Host, RouteHost: p.RouteHost,
			HealthTimeoutSeconds: p.HealthTimeoutSeconds, StableSeconds: *p.StableSeconds,
			StartedAt: time.Now().UTC(),
		}
		res["transaction_id"] = txn
		x := &refresher{d: d, st: st, r: r, t: t, p: &p, beat: beat}
		if err := x.stage(StagePrepared, 30); err != nil {
			return fail("journal", err)
		}
		return x.run(ctx, spec, res)
	}
}

// baseline checks the environment before anything changes, so a site that was already broken
// is refused instead of being blamed on the new runner, and records which checks it passes.
func baseline(ctx context.Context, d Docker, id string, p *refreshParams) (baselineHealth, error) {
	var b baselineHealth
	timeout := time.Duration(min(p.HealthTimeoutSeconds, 60)) * time.Second
	want := healthWant{Host: p.Host}
	// A site that answers 401/403 (IP allow-list, basic auth) keeps that answer as its baseline.
	if code, _, err := appStatus(ctx, d, id, p.Host); err == nil && (code == 401 || code == 403) {
		want.AppStatus = code
	}
	rep, failed, err := waitHealthy(ctx, d, id, want, timeout, 0)
	if err != nil {
		return b, fmt.Errorf("%s is not healthy before the refresh (%s: %v); fix the site first", p.Container, failed, err)
	}
	// Without these the runner's entrypoint would scaffold, clone or composer install on start.
	if _, err := execOut(ctx, d, "exec", id, "sh", "-c", "test -f /var/www/html/composer.json && test -f /var/www/html/vendor/autoload.php"); err != nil {
		return b, fmt.Errorf("%s has no composer.json or vendor/autoload.php, so a new runner would reinstall the site on start; deploy it normally instead", p.Container)
	}
	b = baselineHealth{PHP: rep.PHP, Docroot: rep.Docroot, AppStatus: want.AppStatus, Drush: drushBoots(ctx, d, id)}
	if p.RouteHost != "" {
		code, location, err := RouteProbe(ctx, p.RouteHost)
		b.Route = err == nil && acceptableApp(code, location, want.AppStatus)
	}
	return b, nil
}

func (x *refresher) want() healthWant {
	return healthWant{ImageID: x.t.TargetImageID, PHP: x.t.TargetPHP, Host: x.t.Host, Drush: x.t.Baseline.Drush, AppStatus: x.t.Baseline.AppStatus, RouteHost: routeIf(x.t.Baseline.Route, x.t.RouteHost)}
}

func routeIf(ok bool, host string) string {
	if ok {
		return host
	}
	return ""
}

// run is the cutover. Up to the stop of the original, a failure only removes what this
// transaction created; after it, every failure rolls back to the original container.
func (x *refresher) run(ctx context.Context, spec *envSpec, res map[string]any) (map[string]any, error) {
	t := x.t
	d := x.d
	abort := func(stage string, err error) (map[string]any, error) {
		res["failed_stage"] = stage
		res["error"] = err.Error()
		t.FailedStage, t.Error, t.Outcome = stage, err.Error(), OutcomePreflightFailed
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Minute)
		defer cancel()
		if cerr := removeCandidate(cctx, d, t); cerr != nil {
			// The original was never stopped, so the site serves; the leftover is recovered like a rollback.
			t.Stage = StageRollingBack
			t.Error += "; removing the unstarted replacement failed: " + cerr.Error()
			res["error"] = t.Error
			_ = x.st.save(t)
			return res, errors.New(t.Error)
		}
		if t.Snapshot != nil {
			_, _ = execOut(cctx, d, "exec", "-u", "www-data", t.Original.ID, "sh", "-c", cleanupScript, "sh", t.ID)
		}
		t.Stage = StageAborted
		_ = x.st.archive(t)
		x.r.Log("error", "runner refresh "+t.ID+" stopped before the switch at "+stage+": "+err.Error())
		return res, err
	}

	// The marker tells the runner's entrypoint to skip its startup repair pass, and the copy of
	// settings.php lets a rollback put back exactly the file and permissions that were there.
	out, err := execOut(ctx, d, "exec", "-u", "www-data", t.Original.ID, "sh", "-c", snapshotScript, "sh", t.ID, t.Baseline.Docroot)
	if err != nil {
		return abort("snapshot_settings", fmt.Errorf("could not keep a copy of settings.php: %w", err))
	}
	snap := &settingsSnapshot{}
	if out != "absent" {
		f := strings.Fields(out)
		if len(f) != 3 {
			return abort("snapshot_settings", errors.New("could not read the settings.php checksum"))
		}
		snap = &settingsSnapshot{Present: true, SHA256: f[0], Mode: f[1], DirMode: f[2]}
	}
	t.Snapshot = snap

	if err := x.stage(StageCreatingCandidate, 35); err != nil {
		return abort("journal", err)
	}
	cand := *spec
	cand.Container = t.Candidate.Name
	cand.Image = t.TargetRef
	cand.Labels = map[string]string{"lifna.runner_txn": t.ID}
	for k, v := range spec.Labels {
		cand.Labels[k] = v
	}
	args, vars := containerArgs(&cand, "create")
	err = withEnvFile(vars, func(path string) error {
		out, err := d.Run(ctx, append(args, "--env-file", path, cand.Image)...)
		t.Candidate.ID = strings.TrimSpace(string(out))
		return err
	})
	if err != nil {
		return abort("create_candidate", fmt.Errorf("creating the replacement: %w", err))
	}
	c, exists, err := inspectContainer(ctx, d, t.Candidate.Name)
	if err != nil || !exists {
		return abort("create_candidate", fmt.Errorf("the replacement was not created: %v", err))
	}
	t.Candidate.ID = c.ID
	if c.Image != t.TargetImageID || c.State.Running {
		return abort("create_candidate", fmt.Errorf("the replacement uses image %s, not the verified %s", c.Image, t.TargetImageID))
	}

	if err := x.stage(StageStoppingOriginal, 45); err != nil {
		return abort("journal", err)
	}
	fail := func(stage string, err error) (map[string]any, error) {
		return x.rollback(ctx, stage, err, res)
	}
	if _, err := d.Run(ctx, "stop", "-t", strconv.Itoa(x.p.StopTimeoutSeconds), t.Original.ID); err != nil {
		return fail("stop_original", err)
	}
	// Two runners must never share the writable volume, so the stop is checked, not assumed.
	if o, exists, err := inspectContainer(ctx, d, t.Original.ID); err != nil || !exists || o.State.Running {
		return fail("stop_original", fmt.Errorf("the original container did not stop (%v)", err))
	}
	if err := x.stage(StageRenamingOriginal, 50); err != nil {
		return fail("journal", err)
	}
	if _, err := d.Run(ctx, "rename", t.Original.ID, t.Original.RollbackName); err != nil {
		return fail("rename_original", err)
	}
	if err := x.stage(StageRenamingCandidate, 55); err != nil {
		return fail("journal", err)
	}
	if _, err := d.Run(ctx, "rename", t.Candidate.ID, t.Container); err != nil {
		return fail("rename_candidate", err)
	}
	if err := x.stage(StageStartingCandidate, 60); err != nil {
		return fail("journal", err)
	}
	if _, err := d.Run(ctx, "start", t.Candidate.ID); err != nil {
		return fail("start_candidate", err)
	}
	if err := x.stage(StageValidating, 70); err != nil {
		return fail("journal", err)
	}
	rep, failed, err := waitHealthy(ctx, d, t.Candidate.ID, x.want(), time.Duration(t.HealthTimeoutSeconds)*time.Second, time.Duration(t.StableSeconds)*time.Second)
	res["health"] = rep.asMap()
	if err != nil {
		return fail("health_"+failed, err)
	}

	if err := x.stage(StageCommitted, 90); err != nil {
		// The new runner is healthy, but without a durable commit a restart would roll it back.
		return fail("commit", err)
	}
	res["outcome"] = OutcomeUpdated
	res["resulting_image_id"] = t.TargetImageID
	t.Outcome = OutcomeUpdated
	x.r.Log("info", "runner refresh "+t.ID+" committed: "+t.Container+" runs "+t.TargetImageID+" with PHP "+rep.PHP)

	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Minute)
	defer cancel()
	if err := finishCommit(cctx, d, x.st, t); err != nil {
		res["cleanup_error"] = err.Error()
		x.r.Log("warn", "runner refresh "+t.ID+" succeeded but cleanup failed: "+err.Error())
	}
	return res, nil
}

// finishCommit removes the retained original. A failure here never touches the healthy
// replacement; the journal stays committed and the next recovery retries the cleanup.
func finishCommit(ctx context.Context, d Docker, st *runnerState, t *runnerTxn) error {
	_, _ = execOut(ctx, d, "exec", "-u", "www-data", t.Candidate.ID, "sh", "-c", cleanupScript, "sh", t.ID)
	o, exists, err := inspectContainer(ctx, d, t.Original.ID)
	if err == nil && exists {
		switch {
		case o.Config.Labels["lifna.site"] != t.Site || o.name() != t.Original.RollbackName:
			err = fmt.Errorf("the retained original %s is no longer %s; leaving it", t.Original.ID, t.Original.RollbackName)
		case o.State.Running:
			err = fmt.Errorf("the retained original %s is running; leaving it", t.Original.ID)
		default:
			_, err = d.Run(ctx, "rm", t.Original.ID)
		}
	}
	if err != nil {
		t.CleanupError = err.Error()
		_ = st.save(t)
		return err
	}
	t.Stage = StageCompleted
	t.CleanupError = ""
	return st.archive(t)
}

// removeCandidate stops and removes only this transaction's replacement, found by ID or, if
// the create was cut short, by its unique name and transaction label.
func removeCandidate(ctx context.Context, d Docker, t *runnerTxn) error {
	ref := t.Candidate.ID
	if ref == "" {
		ref = t.Candidate.Name
	}
	c, exists, err := inspectContainer(ctx, d, ref)
	if err != nil || !exists {
		return err
	}
	if c.ID == t.Original.ID || c.Config.Labels["lifna.runner_txn"] != t.ID || c.Config.Labels["lifna.site"] != t.Site {
		return fmt.Errorf("%s is not this refresh's replacement; leaving it", ref)
	}
	t.Candidate.ID = c.ID
	if c.State.Running {
		if _, err := d.Run(ctx, "stop", "-t", "10", c.ID); err != nil {
			return err
		}
	}
	if _, err := d.Run(ctx, "rm", "-f", c.ID); err != nil && !isNoSuch(err) {
		return err
	}
	if _, still, err := inspectContainer(ctx, d, c.ID); err != nil || still {
		return fmt.Errorf("the replacement %s is still there (%v)", c.ID, err)
	}
	return nil
}

func (x *refresher) rollback(ctx context.Context, stage string, cause error, res map[string]any) (map[string]any, error) {
	t := x.t
	t.FailedStage, t.Error = stage, cause.Error()
	res["failed_stage"] = stage
	res["error"] = cause.Error()
	res["resulting_image_id"] = t.Original.ImageID
	x.r.Log("error", "runner refresh "+t.ID+" failed at "+stage+", rolling back: "+cause.Error())
	x.beat.set("runner: roll back", 80)
	// Its own deadline, detached from the job's: a cancelled or timed-out job still rolls back.
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Duration(x.p.RollbackTimeoutSeconds)*time.Second)
	defer cancel()
	rep, err := rollbackTxn(rctx, x.d, x.st, t)
	res["rollback"] = map[string]any{"ok": err == nil, "health": rep.asMap(), "error": errString(err)}
	if err != nil {
		res["outcome"] = OutcomeRollbackFailed
		res["resulting_image_id"] = nil
		x.r.Log("error", "runner refresh "+t.ID+" could not roll back: "+err.Error())
		return res, fmt.Errorf("runner refresh failed at %s (%v) and the rollback failed: %v", stage, cause, err)
	}
	res["outcome"] = OutcomeRolledBack
	x.r.Log("warn", "runner refresh "+t.ID+" rolled back; "+t.Container+" runs its previous image "+t.Original.ImageID)
	return res, fmt.Errorf("runner refresh failed at %s and was rolled back to the previous image: %v", stage, cause)
}

func forwardContext(ctx context.Context, rollback time.Duration) (context.Context, context.CancelFunc, error) {
	deadline, ok := ctx.Deadline()
	if !ok {
		c, cancel := context.WithCancel(ctx)
		return c, cancel, nil
	}
	fwd := deadline.Add(-rollback)
	if time.Until(fwd) < time.Minute {
		return nil, nil, fmt.Errorf("the job timeout leaves under a minute before the %s rollback budget", rollback)
	}
	c, cancel := context.WithDeadline(ctx, fwd)
	return c, cancel, nil
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// rollbackTxn is idempotent and works from Docker's actual state, so it is the same code for
// a failed step, a partial command failure and recovery after an agent restart.
func rollbackTxn(ctx context.Context, d Docker, st *runnerState, t *runnerTxn) (healthReport, error) {
	var rep healthReport
	t.Stage = StageRollingBack
	_ = st.save(t)
	failed := func(err error) (healthReport, error) {
		t.Stage = StageRollbackFailed
		t.Outcome = OutcomeRollbackFailed
		t.Error = strings.TrimPrefix(t.Error+"; rollback: "+err.Error(), "; ")
		_ = st.save(t)
		return rep, err
	}
	// The failed replacement goes first: the original must not start while anything else could
	// write to the volume.
	if err := removeCandidate(ctx, d, t); err != nil {
		return failed(fmt.Errorf("removing the failed replacement: %w", err))
	}
	o, exists, err := inspectContainer(ctx, d, t.Original.ID)
	if err != nil {
		return failed(err)
	}
	if !exists {
		return failed(fmt.Errorf("the original container %s is gone", t.Original.ID))
	}
	if o.Config.Labels["lifna.site"] != t.Site || o.Image != t.Original.ImageID {
		return failed(fmt.Errorf("container %s is no longer the original", t.Original.ID))
	}
	if o.name() != t.Container {
		if other, exists, err := inspectContainer(ctx, d, t.Container); err != nil {
			return failed(err)
		} else if exists && other.ID != o.ID {
			return failed(fmt.Errorf("%s is taken by %s", t.Container, other.ID))
		}
		if _, err := d.Run(ctx, "rename", o.ID, t.Container); err != nil {
			return failed(fmt.Errorf("renaming the original back: %w", err))
		}
	}
	if t.Original.Running {
		if _, err := d.Run(ctx, "start", o.ID); err != nil {
			return failed(fmt.Errorf("starting the original: %w", err))
		}
		want := healthWant{ImageID: t.Original.ImageID, PHP: t.Baseline.PHP, Host: t.Host, Drush: t.Baseline.Drush, AppStatus: t.Baseline.AppStatus, RouteHost: routeIf(t.Baseline.Route, t.RouteHost)}
		var failedCheck string
		rep, failedCheck, err = waitHealthy(ctx, d, o.ID, want, time.Duration(t.HealthTimeoutSeconds)*time.Second, time.Duration(t.StableSeconds)*time.Second)
		if err != nil {
			return failed(fmt.Errorf("the original came back unhealthy (%s: %v)", failedCheck, err))
		}
		if t.Snapshot != nil && t.Snapshot.Present {
			out, err := execOut(ctx, d, "exec", "-u", "www-data", o.ID, "sh", "-c", restoreScript, "sh", t.ID, t.Baseline.Docroot, t.Snapshot.SHA256, t.Snapshot.Mode, t.Snapshot.DirMode)
			if err != nil {
				return failed(fmt.Errorf("restoring settings.php: %w", err))
			}
			if out == "restored" {
				_ = st.save(t)
			}
		}
		_, _ = execOut(ctx, d, "exec", "-u", "www-data", o.ID, "sh", "-c", cleanupScript, "sh", t.ID)
	}
	t.Stage = StageRolledBack
	t.Outcome = OutcomeRolledBack
	return rep, st.archive(t)
}

// recoverTxn finishes a committed transaction or rolls back anything earlier.
func recoverTxn(ctx context.Context, d Docker, st *runnerState, t *runnerTxn, r Reporter) {
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Minute)
	defer cancel()
	if t.Stage == StageCommitted {
		if err := finishCommit(rctx, d, st, t); err != nil {
			r.Log("warn", "runner refresh "+t.ID+": cleanup still failing: "+err.Error())
		}
		return
	}
	if !t.unresolved() {
		_ = st.archive(t)
		return
	}
	r.Log("warn", "runner refresh "+t.ID+" for "+t.Container+" was interrupted at "+t.Stage+"; rolling back")
	if _, err := rollbackTxn(rctx, d, st, t); err != nil {
		r.Log("error", "runner refresh "+t.ID+": rollback failed, manual recovery needed: "+err.Error())
		return
	}
	r.Log("info", "runner refresh "+t.ID+": rolled back to "+t.Original.ImageID)
}

type logReporter struct{ log func(level, message string) }

func (l logReporter) Progress(string, int)      {}
func (l logReporter) Log(level, message string) { l.log(level, message) }

// RecoverRunnerTransactions settles every refresh an agent restart interrupted, before jobs run.
func RecoverRunnerTransactions(ctx context.Context, d Docker, stateDir string, log func(level, message string)) {
	st := newRunnerState(stateDir)
	txns, err := st.list()
	if err != nil {
		log("error", "reading runner refresh journals: "+err.Error())
		return
	}
	for _, t := range txns {
		unlock, err := st.lock(t.Container)
		if err != nil {
			log("error", err.Error())
			continue
		}
		recoverTxn(ctx, d, st, t, logReporter{log})
		unlock()
	}
}
