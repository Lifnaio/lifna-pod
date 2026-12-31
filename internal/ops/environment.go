package ops

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// PollInterval is how often environment operations re-check a container while waiting. Tests set it to 0.
var PollInterval = 5 * time.Second

const maxOutputBytes = 256 * 1024

var (
	volumeName  = regexp.MustCompile(`^lifna-[a-z0-9][a-z0-9-]{0,150}$`)
	imageRef    = regexp.MustCompile(`^[a-z0-9][a-z0-9._/:-]{0,200}(@sha256:[a-f0-9]{64})?$`)
	envKey      = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)
	siteSlug    = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,80}$`)
	docrootPath = regexp.MustCompile(`^/var/www/html(/[A-Za-z0-9._-]+)*$`)
	memoryLimit = regexp.MustCompile(`^[1-9][0-9]{0,5}[kmg]$`)
	acmeEmail   = regexp.MustCompile(`^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,24}$`)
)

// RouterContainer is the Pod's one public entry point: Traefik on ports 80 and 443, routing by
// the traefik.* labels Core sets on each environment and getting certificates from Let's Encrypt.
const (
	RouterContainer = "lifna-router"
	routerVolume    = "lifna-router-acme"
)

type redisSpec struct {
	Container string `json:"container"`
	Image     string `json:"image"`
	Password  string `json:"password"`
	// MaxMemoryMB is what a new sidecar starts with; site.resources changes it afterwards. 0 is no limit.
	MaxMemoryMB int `json:"max_memory_mb"`
}

// meilisearchSpec is the environment's own search sidecar. Enabled=false asks for it, and its
// index volume, to be removed, so Core sends the names either way.
type meilisearchSpec struct {
	Enabled   bool              `json:"enabled"`
	Container string            `json:"container"`
	Volume    string            `json:"volume"`
	Image     string            `json:"image"`
	Memory    string            `json:"memory"`
	Env       map[string]string `json:"env"`
}

// rabbitmqSpec is the environment's own message broker, handled like meilisearchSpec.
type rabbitmqSpec struct {
	Enabled   bool              `json:"enabled"`
	Container string            `json:"container"`
	Volume    string            `json:"volume"`
	Image     string            `json:"image"`
	Memory    string            `json:"memory"`
	Env       map[string]string `json:"env"`
}

// routingSpec asks the Pod to serve the environment publicly through its router.
type routingSpec struct {
	Image     string `json:"image"`
	ACMEEmail string `json:"acme_email"`
}

// limitsSpec caps what one environment can take from a Pod it shares with other sites.
type limitsSpec struct {
	Memory string `json:"memory"`
	Pids   int    `json:"pids"`
}

// DefaultPidsLimit stops a fork bomb or runaway cron in one site from exhausting the Pod's process table.
const DefaultPidsLimit = 2048

type envSpec struct {
	Site        string            `json:"site"`
	Container   string            `json:"container"`
	Volume      string            `json:"volume"`
	Network     string            `json:"network"`
	Image       string            `json:"image"`
	Labels      map[string]string `json:"labels"`
	Env         map[string]string `json:"env"`
	SettingsPHP string            `json:"settings_php"`
	Redis       *redisSpec        `json:"redis"`
	Meilisearch *meilisearchSpec  `json:"meilisearch"`
	RabbitMQ    *rabbitmqSpec     `json:"rabbitmq"`
	Routing     *routingSpec      `json:"routing"`
	Git         *gitSpec          `json:"git"`
	Limits      *limitsSpec       `json:"limits"`
	WaitSeconds int               `json:"wait_seconds"`
}

func (s *envSpec) validate(needImage bool) error {
	if !siteSlug.MatchString(s.Site) {
		return errors.New("params.site is not a valid site slug")
	}
	if !containerName.MatchString(s.Container) || !strings.HasPrefix(s.Container, "lifna-"+s.Site+"-") {
		return fmt.Errorf("params.container must be lifna-%s-<env>", s.Site)
	}
	// Each site gets its own network on a Pod, so one customer's containers can't reach
	// another's database, Redis or PHP even when they share the server.
	if s.Network == "" {
		s.Network = "lifna-" + s.Site + "-net"
	}
	if s.Network != "lifna-"+s.Site+"-net" {
		return fmt.Errorf("params.network must be lifna-%s-net", s.Site)
	}
	if s.Redis != nil {
		if s.Redis.Container != "lifna-"+s.Site+"-redis" || !imageRef.MatchString(s.Redis.Image) || len(s.Redis.Password) < 16 || strings.ContainsAny(s.Redis.Password, "\r\n\x00") {
			return errors.New("params.redis needs container lifna-<site>-redis, a valid image and a password of 16+ characters")
		}
		if s.Redis.MaxMemoryMB != 0 {
			if err := validCacheSize(s.Redis.MaxMemoryMB); err != nil {
				return fmt.Errorf("params.redis.max_memory_mb %w", err)
			}
		}
	}
	if s.Meilisearch != nil {
		if err := s.Meilisearch.validate(s); err != nil {
			return err
		}
	}
	if s.RabbitMQ != nil {
		if err := s.RabbitMQ.validate(s); err != nil {
			return err
		}
	}
	if s.Routing != nil {
		if !imageRef.MatchString(s.Routing.Image) || !acmeEmail.MatchString(s.Routing.ACMEEmail) {
			return errors.New("params.routing needs a valid image and acme_email")
		}
	}
	if s.Git != nil {
		if err := s.Git.validate(s.Site); err != nil {
			return err
		}
	}
	if s.Limits == nil {
		s.Limits = &limitsSpec{}
	}
	if s.Limits.Memory != "" && !memoryLimit.MatchString(s.Limits.Memory) {
		return errors.New("params.limits.memory must look like 512m or 2g")
	}
	if s.Limits.Pids == 0 {
		s.Limits.Pids = DefaultPidsLimit
	}
	if s.Limits.Pids < 64 || s.Limits.Pids > 65536 {
		return errors.New("params.limits.pids must be between 64 and 65536")
	}
	if s.WaitSeconds <= 0 || s.WaitSeconds > 3600 {
		s.WaitSeconds = 900
	}
	if !needImage {
		return nil
	}
	if !volumeName.MatchString(s.Volume) || !strings.HasPrefix(s.Volume, "lifna-"+s.Site+"-") {
		return fmt.Errorf("params.volume must start with lifna-%s-", s.Site)
	}
	if !imageRef.MatchString(s.Image) {
		return errors.New("params.image is not a valid image reference")
	}
	// Labels are limited to Lifna's own and Traefik routing, so a job can't set labels other
	// host tooling might act on.
	if s.Labels["lifna.site"] != s.Site {
		return errors.New("params.labels must set lifna.site to params.site")
	}
	for k, v := range s.Labels {
		if !strings.HasPrefix(k, "lifna.") && !strings.HasPrefix(k, "traefik.") {
			return fmt.Errorf("label %q is not allowed", k)
		}
		if strings.ContainsAny(k+v, "\r\n\x00") {
			return fmt.Errorf("label %q contains a line break", k)
		}
	}
	for k, v := range s.Env {
		if !envKey.MatchString(k) {
			return fmt.Errorf("environment variable name %q is not valid", k)
		}
		// docker --env-file has no quoting, so a line break would start a new variable.
		if strings.ContainsAny(v, "\r\n\x00") {
			return fmt.Errorf("environment variable %s has a multi-line value, which Pods do not support yet", k)
		}
	}
	return nil
}

func (m *meilisearchSpec) validate(s *envSpec) error {
	if m.Container != s.Container+"-meilisearch" {
		return fmt.Errorf("params.meilisearch.container must be %s-meilisearch", s.Container)
	}
	if !volumeName.MatchString(m.Volume) || !strings.HasPrefix(m.Volume, "lifna-"+s.Site+"-") || !strings.HasSuffix(m.Volume, "-meilisearch-data") {
		return fmt.Errorf("params.meilisearch.volume must be lifna-%s-…-meilisearch-data", s.Site)
	}
	if !m.Enabled {
		return nil
	}
	if !imageRef.MatchString(m.Image) {
		return errors.New("params.meilisearch.image is not a valid image reference")
	}
	if !memoryLimit.MatchString(m.Memory) {
		return errors.New("params.meilisearch.memory must look like 512m or 1g")
	}
	// Only Meilisearch's own settings, so a job can't smuggle other variables into the sidecar.
	for k, v := range m.Env {
		if !strings.HasPrefix(k, "MEILI_") || !envKey.MatchString(k) || strings.ContainsAny(v, "\r\n\x00") {
			return fmt.Errorf("params.meilisearch.env: %q is not allowed", k)
		}
	}
	if len(m.Env["MEILI_MASTER_KEY"]) < 16 {
		return errors.New("params.meilisearch.env needs a MEILI_MASTER_KEY of 16+ characters")
	}
	return nil
}

// rabbitmqEnvKeys are the only variables Core may set on the broker, so a job can't smuggle in
// others such as RABBITMQ_ENABLED_PLUGINS_FILE or a config file path.
var rabbitmqEnvKeys = map[string]bool{
	"RABBITMQ_DEFAULT_USER":               true,
	"RABBITMQ_DEFAULT_PASS":               true,
	"RABBITMQ_SERVER_ADDITIONAL_ERL_ARGS": true,
}

var rabbitmqErlArgs = regexp.MustCompile(`^-rabbit total_memory_available_override_value [0-9]{1,15}$`)

func (m *rabbitmqSpec) validate(s *envSpec) error {
	if m.Container != s.Container+"-rabbitmq" {
		return fmt.Errorf("params.rabbitmq.container must be %s-rabbitmq", s.Container)
	}
	if !volumeName.MatchString(m.Volume) || !strings.HasPrefix(m.Volume, "lifna-"+s.Site+"-") || !strings.HasSuffix(m.Volume, "-rabbitmq-data") {
		return fmt.Errorf("params.rabbitmq.volume must be lifna-%s-…-rabbitmq-data", s.Site)
	}
	if !m.Enabled {
		return nil
	}
	if !imageRef.MatchString(m.Image) {
		return errors.New("params.rabbitmq.image is not a valid image reference")
	}
	if !memoryLimit.MatchString(m.Memory) {
		return errors.New("params.rabbitmq.memory must look like 512m or 1g")
	}
	for k, v := range m.Env {
		if !rabbitmqEnvKeys[k] || strings.ContainsAny(v, "\r\n\x00") {
			return fmt.Errorf("params.rabbitmq.env: %q is not allowed", k)
		}
	}
	if args, ok := m.Env["RABBITMQ_SERVER_ADDITIONAL_ERL_ARGS"]; ok && !rabbitmqErlArgs.MatchString(args) {
		return errors.New("params.rabbitmq.env: RABBITMQ_SERVER_ADDITIONAL_ERL_ARGS may only set total_memory_available_override_value")
	}
	if m.Env["RABBITMQ_DEFAULT_USER"] == "" || len(m.Env["RABBITMQ_DEFAULT_PASS"]) < 16 {
		return errors.New("params.rabbitmq.env needs RABBITMQ_DEFAULT_USER and a RABBITMQ_DEFAULT_PASS of 16+ characters")
	}
	return nil
}

func decodeSpec(raw json.RawMessage, needImage bool) (*envSpec, error) {
	var s envSpec
	if err := json.Unmarshal(raw, &s); err != nil {
		return nil, fmt.Errorf("params: %w", err)
	}
	if err := s.validate(needImage); err != nil {
		return nil, err
	}
	return &s, nil
}

// inspectLabels returns a container's labels, or exists=false when there is no such container.
func inspectLabels(ctx context.Context, d Docker, name string) (labels map[string]string, exists bool, err error) {
	out, err := d.Run(ctx, "inspect", "--type", "container", "--format", "{{json .Config.Labels}}", name)
	if err != nil {
		if isNoSuch(err) {
			return nil, false, nil
		}
		return nil, false, err
	}
	labels = map[string]string{}
	if err := json.Unmarshal(out, &labels); err != nil {
		return nil, true, fmt.Errorf("docker inspect labels: %w", err)
	}
	return labels, true, nil
}

func isNoSuch(err error) bool {
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "no such object") || strings.Contains(msg, "no such container") || strings.Contains(msg, "no such volume")
}

// ownedBy refuses to touch a container that exists but belongs to another site or to no one.
func ownedBy(ctx context.Context, d Docker, name, site string) (bool, error) {
	labels, exists, err := inspectLabels(ctx, d, name)
	if err != nil || !exists {
		return exists, err
	}
	if labels["lifna.site"] != site {
		return true, fmt.Errorf("%s exists but is not a Lifna container for site %s", name, site)
	}
	return true, nil
}

// volumeOwnedBy refuses a volume labelled for another site. Volumes from before labels, and ones
// that don't exist, pass on their name alone.
func volumeOwnedBy(ctx context.Context, d Docker, name, site string) error {
	out, err := d.Run(ctx, "volume", "inspect", "--format", "{{json .Labels}}", name)
	if err != nil {
		if isNoSuch(err) {
			return nil
		}
		return err
	}
	labels := map[string]string{}
	if err := json.Unmarshal(out, &labels); err != nil {
		return fmt.Errorf("docker volume inspect labels: %w", err)
	}
	if owner := labels["lifna.site"]; owner != "" && owner != site {
		return fmt.Errorf("%s belongs to another site, not %s", name, site)
	}
	return nil
}

// withEnvFile writes vars to a 0600 file for `docker run --env-file`, so values never appear in
// the host's process list, and removes it afterwards.
func withEnvFile(vars map[string]string, fn func(path string) error) error {
	f, err := os.CreateTemp("", "lifna-env-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	keys := make([]string, 0, len(vars))
	for k := range vars {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		b.WriteString(k + "=" + vars[k] + "\n")
	}
	if _, err := f.WriteString(b.String()); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return fn(f.Name())
}

func ensureNetwork(ctx context.Context, d Docker, name string) error {
	if _, err := d.Run(ctx, "network", "inspect", name); err == nil {
		return nil
	}
	_, err := d.Run(ctx, "network", "create", "--label", "lifna.role=site-network", name)
	return err
}

// ensureRouter starts the Pod's Traefik if it isn't running and joins it to the site's network,
// so it can reach the environment without sites sharing a network with each other.
func ensureRouter(ctx context.Context, d Docker, s *envSpec, r Reporter) error {
	if s.Routing == nil {
		return nil
	}
	labels, exists, err := inspectLabels(ctx, d, RouterContainer)
	if err != nil {
		return err
	}
	if exists && labels["lifna.role"] != "router" {
		return fmt.Errorf("%s exists but is not the Lifna router", RouterContainer)
	}
	if exists && labels["lifna.router_image"] != s.Routing.Image {
		r.Log("info", "replacing the router to change its image")
		if _, err := d.Run(ctx, "rm", "-f", RouterContainer); err != nil {
			return err
		}
		exists = false
	}
	if exists {
		if _, err := d.Run(ctx, "start", RouterContainer); err != nil {
			return err
		}
	} else {
		if _, err := d.Run(ctx, "volume", "create", "--label", "lifna.role=router", routerVolume); err != nil {
			return err
		}
		_, err := d.Run(ctx, "run", "-d", "--name", RouterContainer, "--restart", "unless-stopped",
			"--label", "lifna.role=router", "--label", "lifna.router_image="+s.Routing.Image,
			"-p", "80:80", "-p", "443:443",
			"-v", "/var/run/docker.sock:/var/run/docker.sock:ro", "-v", routerVolume+":/letsencrypt",
			s.Routing.Image,
			"--providers.docker=true",
			"--providers.docker.exposedbydefault=false",
			// Only Lifna environments get routes, never other containers on the host.
			"--providers.docker.constraints=LabelRegex(`lifna.site`, `.+`)",
			"--entrypoints.web.address=:80",
			"--entrypoints.web.http.redirections.entrypoint.to=websecure",
			"--entrypoints.web.http.redirections.entrypoint.scheme=https",
			"--entrypoints.websecure.address=:443",
			"--certificatesresolvers.letsencrypt.acme.email="+s.Routing.ACMEEmail,
			"--certificatesresolvers.letsencrypt.acme.storage=/letsencrypt/acme.json",
			"--certificatesresolvers.letsencrypt.acme.tlschallenge=true")
		if err != nil {
			return fmt.Errorf("starting the router: %w", err)
		}
		r.Log("info", "started "+RouterContainer)
	}
	if _, err := d.Run(ctx, "network", "connect", s.Network, RouterContainer); err != nil && !strings.Contains(strings.ToLower(err.Error()), "already exists") {
		return fmt.Errorf("joining the router to %s: %w", s.Network, err)
	}
	return nil
}

// RedisHealthTimeout is how long a new cache sidecar has to answer an authenticated PING before
// it is rolled back. Tests shorten it.
var RedisHealthTimeout = 30 * time.Second

// redisPing authenticates through REDISCLI_AUTH, which valkey-cli and redis-cli both read, so
// the password stays out of the process list.
const redisPing = `REDISCLI_AUTH="$LIFNA_REDIS_PASSWORD" "$(command -v valkey-cli || command -v redis-cli)" ping`

// redisStart reads the size file, so a limit site.resources changed later survives a restart. The
// first start writes it, and 0mb means no limit.
const redisStart = `conf=` + cacheSizeFile + `
[ -f "$conf" ] || printf 'maxmemory %smb\nmaxmemory-policy ` + cachePolicy + `\n' "$LIFNA_REDIS_MAX_MB" > "$conf"
exec "$(command -v valkey-server || command -v redis-server)" "$conf" --requirepass "$LIFNA_REDIS_PASSWORD"`

func ensureRedis(ctx context.Context, d Docker, s *envSpec, r Reporter) error {
	if s.Redis == nil {
		return nil
	}
	name, prev := s.Redis.Container, s.Redis.Container+"--prev"
	labels, exists, err := inspectLabels(ctx, d, name)
	if err != nil {
		return err
	}
	if exists && labels["lifna.site"] != s.Site {
		return fmt.Errorf("%s exists but is not a Lifna container for site %s", name, s.Site)
	}
	// A retained sidecar from a replacement that was interrupted half way.
	prevLabels, prevExists, err := inspectLabels(ctx, d, prev)
	if err != nil {
		return err
	}
	if prevExists && prevLabels["lifna.site"] != s.Site {
		return fmt.Errorf("%s exists but is not a Lifna container for site %s", prev, s.Site)
	}
	if prevExists && !exists {
		r.Log("warn", "restoring "+name+" from an interrupted replacement")
		if _, err := d.Run(ctx, "rename", prev, name); err != nil {
			return err
		}
		labels, exists, prevExists = prevLabels, true, false
	}
	if prevExists {
		if _, err := d.Run(ctx, "rm", "-f", prev); err != nil && !isNoSuch(err) {
			return err
		}
	}
	if exists && labels["lifna.redis_auth"] == "1" && labels["lifna.redis_image"] == s.Redis.Image {
		_, err := d.Run(ctx, "start", name)
		return err
	}

	// The replacement image is pulled and checked before the current sidecar is touched, so a
	// registry outage or a bad reference leaves the site on its working cache.
	img, err := prepareImage(ctx, d, s.Redis.Image, true, r)
	if err != nil {
		if exists && labels["lifna.redis_auth"] == "1" {
			r.Log("warn", "keeping the current cache sidecar: "+err.Error())
			_, startErr := d.Run(ctx, "start", name)
			return startErr
		}
		return fmt.Errorf("cache sidecar: %w", err)
	}

	if exists {
		// The sidecar is only a cache with no volume, so swapping its image (Redis to Valkey, say)
		// costs the site a cold cache. The old one is kept, stopped, until the new one answers.
		r.Log("info", "replacing the cache sidecar to run "+s.Redis.Image+" with a password")
		if _, err := d.Run(ctx, "stop", name); err != nil && !isNoSuch(err) {
			return err
		}
		if _, err := d.Run(ctx, "rename", name, prev); err != nil {
			_, _ = d.Run(ctx, "start", name)
			return err
		}
	}
	err = withEnvFile(map[string]string{"LIFNA_REDIS_PASSWORD": s.Redis.Password, "LIFNA_REDIS_MAX_MB": strconv.Itoa(s.Redis.MaxMemoryMB)}, func(path string) error {
		_, err := d.Run(ctx, "run", "-d", "--name", name, "--restart", "unless-stopped",
			"--network", s.Network, "--env-file", path,
			"--label", "lifna.site="+s.Site, "--label", "lifna.role=redis", "--label", "lifna.redis_auth=1",
			"--label", "lifna.redis_image="+s.Redis.Image, "--pull=never",
			// Valkey images name the server valkey-server; Redis images call it redis-server.
			img.Ref, "sh", "-c", redisStart)
		return err
	})
	if err == nil {
		err = waitForRedis(ctx, d, name, time.Now().Add(RedisHealthTimeout))
	}
	if err != nil {
		if !exists {
			return fmt.Errorf("starting the cache sidecar: %w", err)
		}
		return rollBackRedis(ctx, d, name, prev, err, r)
	}
	if exists {
		if _, err := d.Run(ctx, "rm", "-f", prev); err != nil && !isNoSuch(err) {
			r.Log("warn", "could not remove the previous cache sidecar "+prev+": "+err.Error())
		}
	}
	return nil
}

func waitForRedis(ctx context.Context, d Docker, name string, deadline time.Time) error {
	last := ""
	for {
		res, err := d.Exec(ctx, nil, "exec", name, "sh", "-c", redisPing)
		if err == nil && res.ExitCode == 0 && strings.TrimSpace(string(res.Stdout)) == "PONG" {
			return nil
		}
		if err != nil {
			last = err.Error()
		} else {
			last = strings.TrimSpace(string(res.Stdout) + " " + string(res.Stderr))
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%s did not answer an authenticated PING: %s", name, truncate(last))
		}
		if err := sleep(ctx); err != nil {
			return err
		}
	}
}

// rollBackRedis puts the previous sidecar back under its own name, so the site's settings,
// which address it by name, reach it again.
func rollBackRedis(ctx context.Context, d Docker, name, prev string, cause error, r Reporter) error {
	r.Log("warn", "the new cache sidecar failed, restoring the previous one: "+cause.Error())
	if _, err := d.Run(ctx, "rm", "-f", name); err != nil && !isNoSuch(err) {
		return fmt.Errorf("%w; removing the failed sidecar also failed: %v", cause, err)
	}
	if _, err := d.Run(ctx, "rename", prev, name); err != nil {
		return fmt.Errorf("%w; restoring %s also failed: %v", cause, prev, err)
	}
	if _, err := d.Run(ctx, "start", name); err != nil {
		return fmt.Errorf("%w; starting the restored sidecar also failed: %v", cause, err)
	}
	return fmt.Errorf("the new cache sidecar was rolled back: %w", cause)
}

// ensureMeilisearch runs, or removes, the environment's Meilisearch. It publishes no port: only
// containers on the site's network can reach it, and they still need the master key.
func ensureMeilisearch(ctx context.Context, d Docker, s *envSpec, r Reporter) error {
	m := s.Meilisearch
	if m == nil {
		return nil
	}
	labels, exists, err := inspectLabels(ctx, d, m.Container)
	if err != nil {
		return err
	}
	if exists && labels["lifna.site"] != s.Site {
		return fmt.Errorf("%s exists but is not a Lifna container for site %s", m.Container, s.Site)
	}
	if !m.Enabled {
		if exists {
			if _, err := d.Run(ctx, "rm", "-f", m.Container); err != nil {
				return err
			}
			r.Log("info", "removed "+m.Container)
		}
		if _, err := d.Run(ctx, "volume", "rm", "-f", m.Volume); err != nil && !isNoSuch(err) {
			return err
		}
		return nil
	}
	if exists && labels["lifna.meilisearch_image"] == m.Image {
		// A changed limit reaches a running search engine without a restart. Keeping the old one is no reason to fail a deploy.
		if _, err := d.Run(ctx, "update", "--memory", m.Memory, "--memory-swap", m.Memory, m.Container); err != nil {
			r.Log("warn", "could not change the memory limit of "+m.Container+": "+err.Error())
		}
		_, err := d.Run(ctx, "start", m.Container)
		return err
	}
	if exists {
		r.Log("info", "replacing "+m.Container+" to change its image")
		if _, err := d.Run(ctx, "rm", "-f", m.Container); err != nil {
			return err
		}
	}
	if _, err := d.Run(ctx, "volume", "create", "--label", "lifna.site="+s.Site, m.Volume); err != nil {
		return err
	}
	return withEnvFile(m.Env, func(path string) error {
		_, err := d.Run(ctx, "run", "-d", "--name", m.Container, "--restart", "unless-stopped",
			"--network", s.Network, "--memory", m.Memory, "--memory-swap", m.Memory, "--env-file", path,
			"--label", "lifna.site="+s.Site, "--label", "lifna.role=meilisearch", "--label", "lifna.meilisearch_image="+m.Image,
			"-v", m.Volume+":/meili_data", m.Image)
		return err
	})
}

// ensureRabbitmq runs, or removes, the environment's RabbitMQ. Like Meilisearch it publishes no
// port. The hostname is fixed because RabbitMQ keeps its data under rabbit@<hostname>: with
// Docker's random hostname a recreated container would start with an empty broker.
func ensureRabbitmq(ctx context.Context, d Docker, s *envSpec, r Reporter) error {
	m := s.RabbitMQ
	if m == nil {
		return nil
	}
	labels, exists, err := inspectLabels(ctx, d, m.Container)
	if err != nil {
		return err
	}
	if exists && labels["lifna.site"] != s.Site {
		return fmt.Errorf("%s exists but is not a Lifna container for site %s", m.Container, s.Site)
	}
	if !m.Enabled {
		if exists {
			if _, err := d.Run(ctx, "rm", "-f", m.Container); err != nil {
				return err
			}
			r.Log("info", "removed "+m.Container)
		}
		if _, err := d.Run(ctx, "volume", "rm", "-f", m.Volume); err != nil && !isNoSuch(err) {
			return err
		}
		return nil
	}
	if exists && labels["lifna.rabbitmq_image"] == m.Image {
		_, err := d.Run(ctx, "start", m.Container)
		return err
	}
	if exists {
		r.Log("info", "replacing "+m.Container+" to change its image")
		if _, err := d.Run(ctx, "rm", "-f", m.Container); err != nil {
			return err
		}
	}
	if _, err := d.Run(ctx, "volume", "create", "--label", "lifna.site="+s.Site, m.Volume); err != nil {
		return err
	}
	return withEnvFile(m.Env, func(path string) error {
		_, err := d.Run(ctx, "run", "-d", "--name", m.Container, "--hostname", "rabbitmq", "--restart", "unless-stopped",
			"--network", s.Network, "--memory", m.Memory, "--env-file", path,
			"--label", "lifna.site="+s.Site, "--label", "lifna.role=rabbitmq", "--label", "lifna.rabbitmq_image="+m.Image,
			"-v", m.Volume+":/var/lib/rabbitmq", m.Image)
		return err
	})
}

// docrootProbe mirrors Core's detection: composer's drupal-scaffold web-root first, then the usual folders.
const docrootProbe = `composer_docroot="$(php -r '
$composer = "/var/www/html/composer.json";
if (! is_file($composer)) { exit(0); }
$json = json_decode(file_get_contents($composer), true);
$root = $json["extra"]["drupal-scaffold"]["locations"]["web-root"] ?? "";
if (! is_string($root) || $root === "") { exit(0); }
$parts = array_filter(explode("/", trim($root, "/")), fn ($part) => $part !== "" && $part !== ".");
if (in_array("..", $parts, true)) { exit(0); }
$root = implode("/", $parts);
echo $root === "" || $root === "." ? "/var/www/html" : "/var/www/html/" . $root;
' 2>/dev/null || true)"
if [ -n "${composer_docroot}" ] && [ -f "${composer_docroot}/index.php" ] && [ -d "${composer_docroot}/core" ]; then
    printf '%s' "${composer_docroot}"; exit 0
fi
for docroot in /var/www/html/web /var/www/html/public_html /var/www/html; do
    if [ -f "${docroot}/index.php" ] && [ -d "${docroot}/core" ]; then printf '%s' "${docroot}"; exit 0; fi
done
exit 1`

func sleep(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(PollInterval):
		return nil
	}
}

func waitForDocroot(ctx context.Context, d Docker, container string, deadline time.Time) (string, error) {
	for {
		res, err := d.Exec(ctx, nil, "exec", container, "sh", "-c", docrootProbe)
		if err == nil && res.ExitCode == 0 {
			if root := strings.TrimSpace(string(res.Stdout)); docrootPath.MatchString(root) && !strings.Contains(root, "..") {
				return root, nil
			}
		}
		if time.Now().After(deadline) {
			return "", fmt.Errorf("%s did not create a Drupal document root in time", container)
		}
		if err := sleep(ctx); err != nil {
			return "", err
		}
	}
}

func writeSettings(ctx context.Context, d Docker, container, docroot, contents string) error {
	if strings.TrimSpace(contents) == "" || strings.TrimSpace(contents) == "<?php" {
		return nil
	}
	if !strings.HasPrefix(contents, "<?php") {
		return errors.New("params.settings_php must be a PHP file")
	}
	res, err := d.Exec(ctx, []byte(contents), "exec", "-i", "-u", "www-data", container, "tee", docroot+"/sites/default/lifna.settings.php")
	if err != nil {
		return err
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("writing lifna.settings.php: %s", strings.TrimSpace(string(res.Stderr)))
	}
	// Matches the config_sync_directory default in lifna.settings.php.
	_, err = d.Exec(ctx, nil, "exec", "-u", "www-data", container, "mkdir", "-p", docroot+"/../config/sync")
	return err
}

func waitForHealthy(ctx context.Context, d Docker, container string, deadline time.Time) (bool, string) {
	last := ""
	for {
		out, err := d.Run(ctx, "inspect", "--format", "{{.State.Running}} {{if .State.Health}}{{.State.Health.Status}}{{end}}", container)
		if err == nil {
			fields := strings.Fields(string(out))
			running := len(fields) > 0 && fields[0] == "true"
			health := ""
			if len(fields) > 1 {
				health = fields[1]
			}
			last = health
			if running && (health == "" || health == "healthy") {
				return true, health
			}
		}
		if time.Now().After(deadline) {
			return false, last
		}
		if err := sleep(ctx); err != nil {
			return false, last
		}
	}
}

func containerLogs(ctx context.Context, d Docker, container string) string {
	res, err := d.Exec(ctx, nil, "logs", "--tail", "40", container)
	if err != nil {
		return ""
	}
	return truncate(string(res.Stdout) + string(res.Stderr))
}

func truncate(s string) string {
	if len(s) > maxOutputBytes {
		return s[len(s)-maxOutputBytes:]
	}
	return s
}

// bootRuntime brings a started container to a usable state: docroot found, settings written, healthy.
func bootRuntime(ctx context.Context, d Docker, s *envSpec, r Reporter) (map[string]any, error) {
	deadline := time.Now().Add(time.Duration(s.WaitSeconds) * time.Second)
	r.Progress("wait for Drupal", 40)
	docroot, err := waitForDocroot(ctx, d, s.Container, deadline)
	if err != nil {
		r.Log("error", containerLogs(ctx, d, s.Container))
		return nil, err
	}
	r.Progress("write settings", 60)
	if err := writeSettings(ctx, d, s.Container, docroot, s.SettingsPHP); err != nil {
		return nil, err
	}
	r.Progress("wait for healthy", 70)
	healthy, health := waitForHealthy(ctx, d, s.Container, deadline)
	if !healthy {
		r.Log("error", containerLogs(ctx, d, s.Container))
		return nil, fmt.Errorf("%s did not become healthy (health %q)", s.Container, health)
	}
	return map[string]any{"container": s.Container, "docroot": docroot, "healthy": true}, nil
}

// containerArgs is the docker run/create command line for an environment container, without
// the env file and image. Secrets go in the returned variables, never on the command line.
// --pull=never: by the time this runs the image has been prepared and verified, so starting a
// container never depends on the registry.
func containerArgs(s *envSpec, verb ...string) ([]string, map[string]string) {
	labels := make([]string, 0, len(s.Labels))
	for k := range s.Labels {
		labels = append(labels, k)
	}
	sort.Strings(labels)
	args := append(append([]string{}, verb...), "--name", s.Container, "--restart", "unless-stopped", "--network", s.Network)
	args = append(args, "--pids-limit", strconv.Itoa(s.Limits.Pids))
	if s.Limits.Memory != "" {
		// Same as the memory cap, so the container can't spill into swap and slow every site.
		args = append(args, "--memory", s.Limits.Memory, "--memory-swap", s.Limits.Memory)
	}
	for _, k := range labels {
		args = append(args, "--label", k+"="+s.Labels[k])
	}
	args = append(args, "-v", s.Volume+":/var/www/html")
	vars := s.Env
	if s.Git != nil {
		// The entrypoint clones from the read-only mirror on first boot, so no git
		// credential ever exists in the tenant container.
		args = append(args, "-v", s.Git.MirrorVolume+":"+MirrorPath+":ro")
		vars = make(map[string]string, len(s.Env)+3)
		for k, v := range s.Env {
			vars[k] = v
		}
		vars["LIFNA_GIT_MIRROR"] = MirrorPath
		vars["LIFNA_GIT_URL"] = s.Git.URL
		vars["LIFNA_GIT_BRANCH"] = s.Git.Branch
	}
	return append(args, "--pull=never"), vars
}

func environmentEnsure(d Docker) Handler {
	return func(ctx context.Context, raw json.RawMessage, r Reporter) (map[string]any, error) {
		s, err := decodeSpec(raw, true)
		if err != nil {
			return nil, err
		}
		if _, err := ownedBy(ctx, d, s.Container, s.Site); err != nil {
			return nil, err
		}
		r.Progress("prepare network and volume", 5)
		if err := ensureNetwork(ctx, d, s.Network); err != nil {
			return nil, err
		}
		if _, err := d.Run(ctx, "volume", "create", "--label", "lifna.site="+s.Site, s.Volume); err != nil {
			return nil, err
		}
		r.Progress("start sidecars", 10)
		if err := ensureRedis(ctx, d, s, r); err != nil {
			return nil, err
		}
		if err := ensureMeilisearch(ctx, d, s, r); err != nil {
			return nil, err
		}
		if err := ensureRabbitmq(ctx, d, s, r); err != nil {
			return nil, err
		}
		if err := ensureRouter(ctx, d, s, r); err != nil {
			return nil, err
		}
		if s.Routing != nil {
			// The router sits on several site networks; this tells it which one reaches this container.
			s.Labels["traefik.docker.network"] = s.Network
		}
		// The image must be on the Pod before the old container goes, so a registry outage or a
		// bad reference leaves the environment serving instead of removed.
		r.Progress("prepare image", 15)
		if _, err := prepareImage(ctx, d, s.Image, true, r); err != nil {
			return nil, err
		}
		if _, err := d.Run(ctx, "rm", "-f", s.Container); err != nil && !isNoSuch(err) {
			return nil, err
		}

		r.Progress("start container", 20)
		args, vars := containerArgs(s, "run", "-d")
		err = withEnvFile(vars, func(path string) error {
			_, err := d.Run(ctx, append(args, "--env-file", path, s.Image)...)
			return err
		})
		if err != nil {
			return nil, fmt.Errorf("starting %s: %w", s.Container, err)
		}
		r.Log("info", "started "+s.Container)
		return bootRuntime(ctx, d, s, r)
	}
}

func environmentStart(d Docker) Handler {
	return func(ctx context.Context, raw json.RawMessage, r Reporter) (map[string]any, error) {
		s, err := decodeSpec(raw, false)
		if err != nil {
			return nil, err
		}
		exists, err := ownedBy(ctx, d, s.Container, s.Site)
		if err != nil {
			return nil, err
		}
		if !exists {
			return nil, fmt.Errorf("%s does not exist on this Pod; create the environment first", s.Container)
		}
		if err := ensureNetwork(ctx, d, s.Network); err != nil {
			return nil, err
		}
		if err := ensureRedis(ctx, d, s, r); err != nil {
			return nil, err
		}
		if err := ensureMeilisearch(ctx, d, s, r); err != nil {
			return nil, err
		}
		if err := ensureRabbitmq(ctx, d, s, r); err != nil {
			return nil, err
		}
		if err := ensureRouter(ctx, d, s, r); err != nil {
			return nil, err
		}
		r.Progress("start container", 20)
		if _, err := d.Run(ctx, "start", s.Container); err != nil {
			return nil, err
		}
		return bootRuntime(ctx, d, s, r)
	}
}

func environmentStop(d Docker) Handler {
	return func(ctx context.Context, raw json.RawMessage, r Reporter) (map[string]any, error) {
		s, err := decodeSpec(raw, false)
		if err != nil {
			return nil, err
		}
		exists, err := ownedBy(ctx, d, s.Container, s.Site)
		if err != nil {
			return nil, err
		}
		if !exists {
			return map[string]any{"stopped": true, "existed": false}, nil
		}
		if _, err := d.Run(ctx, "stop", s.Container); err != nil {
			return nil, err
		}
		// A stopped environment shouldn't keep its sidecars' memory reserved.
		for _, sidecar := range []string{s.Container + "-meilisearch", s.Container + "-rabbitmq"} {
			if exists, err := ownedBy(ctx, d, sidecar, s.Site); err == nil && exists {
				if _, err := d.Run(ctx, "stop", sidecar); err != nil {
					return nil, err
				}
			}
		}
		return map[string]any{"stopped": true, "existed": true}, nil
	}
}

// resourcesRemove deletes containers and volumes of one site. Every name must carry the site's
// prefix and every container its lifna.site label, so a job can't remove another site's data.
func resourcesRemove(d Docker) Handler {
	return func(ctx context.Context, raw json.RawMessage, r Reporter) (map[string]any, error) {
		var p struct {
			Site       string   `json:"site"`
			Containers []string `json:"containers"`
			Volumes    []string `json:"volumes"`
		}
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, fmt.Errorf("params: %w", err)
		}
		if !siteSlug.MatchString(p.Site) {
			return nil, errors.New("params.site is not a valid site slug")
		}
		prefix := "lifna-" + p.Site + "-"
		for _, c := range p.Containers {
			if !containerName.MatchString(c) || !strings.HasPrefix(c, prefix) {
				return nil, fmt.Errorf("container %q is not named for site %s", c, p.Site)
			}
		}
		for _, v := range p.Volumes {
			if !volumeName.MatchString(v) || !strings.HasPrefix(v, prefix) {
				return nil, fmt.Errorf("volume %q is not named for site %s", v, p.Site)
			}
		}
		// Checked before anything is removed, so a refusal leaves the site whole.
		for _, v := range p.Volumes {
			if err := volumeOwnedBy(ctx, d, v, p.Site); err != nil {
				return nil, err
			}
		}
		removed := []string{}
		for _, c := range p.Containers {
			exists, err := ownedBy(ctx, d, c, p.Site)
			if err != nil {
				return nil, err
			}
			if !exists {
				continue
			}
			if _, err := d.Run(ctx, "rm", "-f", c); err != nil {
				return nil, err
			}
			removed = append(removed, c)
			r.Log("info", "removed container "+c)
		}
		for _, v := range p.Volumes {
			if _, err := d.Run(ctx, "volume", "rm", "-f", v); err != nil && !isNoSuch(err) {
				return nil, err
			}
			removed = append(removed, v)
			r.Log("info", "removed volume "+v)
		}
		return map[string]any{"removed": removed}, nil
	}
}

// environmentDrush runs drush inside the tenant's own container as www-data. The command string
// is interpreted by the tenant container's shell, which is the same access the site's shell gives.
func environmentDrush(d Docker) Handler {
	return func(ctx context.Context, raw json.RawMessage, r Reporter) (map[string]any, error) {
		var p struct {
			Site      string `json:"site"`
			Container string `json:"container"`
			Command   string `json:"command"`
		}
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, fmt.Errorf("params: %w", err)
		}
		if !siteSlug.MatchString(p.Site) || !containerName.MatchString(p.Container) || !strings.HasPrefix(p.Container, "lifna-"+p.Site+"-") {
			return nil, errors.New("params.site and params.container must name a Lifna environment")
		}
		if p.Command == "" || len(p.Command) > 4000 || strings.ContainsRune(p.Command, 0) {
			return nil, errors.New("params.command must be 1 to 4000 characters")
		}
		exists, err := ownedBy(ctx, d, p.Container, p.Site)
		if err != nil {
			return nil, err
		}
		if !exists {
			return nil, fmt.Errorf("%s does not exist on this Pod", p.Container)
		}
		r.Progress("drush", 10)
		res, err := d.Exec(ctx, nil, "exec", "-u", "www-data", "-w", "/var/www/html", p.Container, "sh", "-lc", "vendor/bin/drush "+p.Command)
		if err != nil {
			return nil, err
		}
		return map[string]any{"exit_code": res.ExitCode, "output": truncate(string(res.Stdout) + string(res.Stderr))}, nil
	}
}

func httpStatus(ctx context.Context, d Docker, container string) int {
	res, err := d.Exec(ctx, nil, "exec", container, "curl", "-sS", "-o", "/dev/null", "-w", "%{http_code}", "http://localhost/")
	if err != nil {
		return 0
	}
	code, _ := strconv.Atoi(strings.TrimSpace(string(res.Stdout)))
	return code
}
