package ops

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

// scriptDocker records every docker call and answers from a small model of containers.
type scriptDocker struct {
	calls      []string
	labels     map[string]string // container -> JSON labels
	envFile    string
	stdin      string
	docroot    string
	health     string
	drushExit  int
	drushOut   string
	failRunFor string
	images     map[string]string // reference -> JSON from docker image inspect
	failPull   map[string]bool   // references whose pull fails as if the registry were down
	pingReply  string            // what the cache sidecar answers; "" means PONG
	// volume -> JSON labels
	volumeLabels map[string]string
}

func newScript() *scriptDocker {
	return &scriptDocker{labels: map[string]string{}, images: map[string]string{}, failPull: map[string]bool{}, docroot: "/var/www/html/web", health: "healthy"}
}

func imageJSON(ref string) string {
	digests := "[]"
	if repo, digest, ok := splitDigest(ref); ok {
		digests = `["` + repo + "@" + digest + `"]`
	}
	return `{"Id":"sha256:local-` + strings.NewReplacer("/", "-", ":", "-", "@", "-").Replace(ref) + `","RepoDigests":` + digests + `,"Os":"linux","Architecture":"` + HostArch + `"}`
}

func (s *scriptDocker) Run(_ context.Context, args ...string) ([]byte, error) {
	s.calls = append(s.calls, strings.Join(args, " "))
	switch args[0] {
	case "volume":
		if args[1] == "inspect" {
			name := args[len(args)-1]
			if l, ok := s.volumeLabels[name]; ok {
				return []byte(l), nil
			}
			return nil, errors.New("Error response from daemon: get " + name + ": no such volume")
		}
	case "image":
		ref := args[len(args)-1]
		if img, ok := s.images[ref]; ok {
			return []byte(img), nil
		}
		return nil, errors.New("Error response from daemon: No such image: " + ref)
	case "pull":
		ref := args[len(args)-1]
		if s.failPull[ref] {
			return nil, errors.New("Error response from daemon: Get https://registry-1.docker.io/v2/: net/http: TLS handshake timeout")
		}
		s.images[ref] = imageJSON(ref)
	case "rename":
		s.labels[args[2]] = s.labels[args[1]]
		delete(s.labels, args[1])
	case "rm":
		delete(s.labels, args[len(args)-1])
	case "inspect":
		name := args[len(args)-1]
		l, ok := s.labels[name]
		if !ok {
			return nil, errors.New("Error: No such object: " + name)
		}
		if strings.Contains(strings.Join(args, " "), "State.Running") {
			return []byte("true " + s.health), nil
		}
		return []byte(l), nil
	case "run":
		runLabels := map[string]string{}
		for i, a := range args {
			if a == "--label" {
				k, v, _ := strings.Cut(args[i+1], "=")
				runLabels[k] = v
			}
		}
		for i, a := range args {
			if a == "--env-file" {
				b, _ := os.ReadFile(args[i+1])
				s.envFile += string(b)
			}
			if a == "--name" {
				if args[i+1] == s.failRunFor {
					return nil, errors.New("docker run: image not found")
				}
				b, _ := json.Marshal(runLabels)
				s.labels[args[i+1]] = string(b)
			}
		}
	}
	return nil, nil
}

func (s *scriptDocker) Exec(_ context.Context, stdin []byte, args ...string) (ExecResult, error) {
	s.calls = append(s.calls, strings.Join(args, " "))
	if stdin != nil {
		s.stdin = string(stdin)
	}
	for i, a := range args {
		if a == "--env-file" {
			b, _ := os.ReadFile(args[i+1])
			s.envFile += string(b)
		}
	}
	joined := strings.Join(args, " ")
	switch {
	case strings.Contains(joined, "composer_docroot"):
		if s.docroot == "" {
			return ExecResult{ExitCode: 1}, nil
		}
		return ExecResult{Stdout: []byte(s.docroot)}, nil
	case strings.Contains(joined, "vendor/bin/drush"):
		return ExecResult{Stdout: []byte(s.drushOut), ExitCode: s.drushExit}, nil
	case strings.Contains(joined, "curl"):
		return ExecResult{Stdout: []byte("302")}, nil
	case strings.Contains(joined, " ping"):
		if s.pingReply != "" {
			return ExecResult{Stdout: []byte(s.pingReply), ExitCode: 1}, nil
		}
		return ExecResult{Stdout: []byte("PONG\n")}, nil
	}
	return ExecResult{}, nil
}

func (s *scriptDocker) called(prefix string) bool {
	for _, c := range s.calls {
		if strings.HasPrefix(c, prefix) {
			return true
		}
	}
	return false
}

func ensureParams(t *testing.T, mutate func(map[string]any)) json.RawMessage {
	t.Helper()
	p := map[string]any{
		"site":         "acme",
		"container":    "lifna-acme-main",
		"volume":       "lifna-acme-main-7-data",
		"image":        "ghcr.io/lifnaio/drupal-runner:php8.3",
		"labels":       map[string]string{"lifna.site": "acme", "traefik.enable": "true"},
		"env":          map[string]string{"LIFNA_SITE_NAME": "Acme", "STRIPE_KEY": "sk_live_secret"},
		"settings_php": "<?php\n$settings['x'] = 1;\n",
		"redis":        map[string]string{"container": "lifna-acme-redis", "image": "valkey/valkey:9-alpine", "password": "0123456789abcdef0123"},
		"wait_seconds": 1,
	}
	if mutate != nil {
		mutate(p)
	}
	b, _ := json.Marshal(p)
	return b
}

func TestEnsureStartsEnvironmentWithoutSecretsInArgs(t *testing.T) {
	PollInterval = 0
	d := newScript()
	res, err := Default(d)["environment.ensure@1"](context.Background(), ensureParams(t, nil), &nopReporter{})
	if err != nil {
		t.Fatal(err)
	}
	if res["docroot"] != "/var/www/html/web" || res["healthy"] != true {
		t.Fatalf("result %v", res)
	}
	for _, c := range d.calls {
		if strings.Contains(c, "sk_live_secret") || strings.Contains(c, "0123456789abcdef0123") {
			t.Fatalf("secret in docker args: %s", c)
		}
	}
	if !strings.Contains(d.envFile, "STRIPE_KEY=sk_live_secret\n") || !strings.Contains(d.envFile, "LIFNA_REDIS_PASSWORD=0123456789abcdef0123\n") {
		t.Fatalf("env file %q", d.envFile)
	}
	if !d.called("network inspect lifna-acme-net") || !d.called("run -d --name lifna-acme-main --restart unless-stopped --network lifna-acme-net") {
		t.Fatalf("not on the site network: %v", d.calls)
	}
	if !d.called("run -d --name lifna-acme-redis") || !d.called("run -d --name lifna-acme-main") || !d.called("volume create") {
		t.Fatalf("calls %v", d.calls)
	}
	if !strings.HasPrefix(d.stdin, "<?php") || !d.called("exec -i -u www-data lifna-acme-main tee /var/www/html/web/sites/default/lifna.settings.php") {
		t.Fatalf("settings not written: %v", d.calls)
	}
}

func TestEnsureCapsProcessesByDefault(t *testing.T) {
	PollInterval = 0
	d := newScript()
	if _, err := Default(d)["environment.ensure@1"](context.Background(), ensureParams(t, nil), &nopReporter{}); err != nil {
		t.Fatal(err)
	}
	if !d.called("run -d --name lifna-acme-main --restart unless-stopped --network lifna-acme-net --pids-limit 2048 --label") {
		t.Fatalf("no pids limit: %v", d.calls)
	}
}

func TestEnsureAppliesCoresMemoryLimit(t *testing.T) {
	PollInterval = 0
	d := newScript()
	params := ensureParams(t, func(p map[string]any) { p["limits"] = map[string]any{"memory": "1536m", "pids": 512} })
	if _, err := Default(d)["environment.ensure@1"](context.Background(), params, &nopReporter{}); err != nil {
		t.Fatal(err)
	}
	if !d.called("run -d --name lifna-acme-main --restart unless-stopped --network lifna-acme-net --pids-limit 512 --memory 1536m --memory-swap 1536m --label") {
		t.Fatalf("limits not applied: %v", d.calls)
	}
}

func TestEnsureRefusesUnsafeParams(t *testing.T) {
	cases := map[string]func(map[string]any){
		"other site container": func(p map[string]any) { p["container"] = "lifna-other-main" },
		"foreign volume":       func(p map[string]any) { p["volume"] = "lifna-other-main-data" },
		"flag as image":        func(p map[string]any) { p["image"] = "--privileged" },
		"docker label": func(p map[string]any) {
			p["labels"] = map[string]string{"lifna.site": "acme", "com.docker.compose.project": "x"}
		},
		"label for other site": func(p map[string]any) { p["labels"] = map[string]string{"lifna.site": "other"} },
		"multi-line env":       func(p map[string]any) { p["env"] = map[string]string{"KEY": "a\nINJECTED=1"} },
		"bad env name":         func(p map[string]any) { p["env"] = map[string]string{"A-B": "x"} },
		"shared network":       func(p map[string]any) { p["network"] = "lifna-net" },
		"other site network":   func(p map[string]any) { p["network"] = "lifna-other-net" },
		"short redis password": func(p map[string]any) {
			p["redis"] = map[string]string{"container": "lifna-acme-redis", "image": "redis:7", "password": "short"}
		},
		"meilisearch for another env": func(p map[string]any) {
			m := meiliParams(true)
			m["container"] = "lifna-acme-other-meilisearch"
			p["meilisearch"] = m
		},
		"meilisearch volume of another site": func(p map[string]any) {
			m := meiliParams(false)
			m["volume"] = "lifna-other-main-7-meilisearch-data"
			p["meilisearch"] = m
		},
		"meilisearch extra env": func(p map[string]any) {
			m := meiliParams(true)
			m["env"].(map[string]string)["LD_PRELOAD"] = "/tmp/x.so"
			p["meilisearch"] = m
		},
		"meilisearch short key": func(p map[string]any) {
			m := meiliParams(true)
			m["env"].(map[string]string)["MEILI_MASTER_KEY"] = "short"
			p["meilisearch"] = m
		},
		"router image flag": func(p map[string]any) {
			p["routing"] = map[string]string{"image": "--privileged", "acme_email": "ops@example.com"}
		},
		"router email flag": func(p map[string]any) {
			p["routing"] = map[string]string{"image": "traefik:v3.6", "acme_email": "--log.level=DEBUG"}
		},
		"memory limit flag": func(p map[string]any) { p["limits"] = map[string]any{"memory": "--privileged"} },
		"tiny pids limit":   func(p map[string]any) { p["limits"] = map[string]any{"pids": 5} },
		"meilisearch memory flag": func(p map[string]any) {
			m := meiliParams(true)
			m["memory"] = "--privileged"
			p["meilisearch"] = m
		},
		"rabbitmq for another env": func(p map[string]any) {
			m := rabbitParams(true)
			m["container"] = "lifna-acme-other-rabbitmq"
			p["rabbitmq"] = m
		},
		"rabbitmq volume of another site": func(p map[string]any) {
			m := rabbitParams(false)
			m["volume"] = "lifna-other-main-7-rabbitmq-data"
			p["rabbitmq"] = m
		},
		"rabbitmq extra env": func(p map[string]any) {
			m := rabbitParams(true)
			m["env"].(map[string]string)["RABBITMQ_CONFIG_FILE"] = "/tmp/evil"
			p["rabbitmq"] = m
		},
		"rabbitmq erlang args": func(p map[string]any) {
			m := rabbitParams(true)
			m["env"].(map[string]string)["RABBITMQ_SERVER_ADDITIONAL_ERL_ARGS"] = "-eval 'os:cmd(\"id\")'"
			p["rabbitmq"] = m
		},
		"rabbitmq short password": func(p map[string]any) {
			m := rabbitParams(true)
			m["env"].(map[string]string)["RABBITMQ_DEFAULT_PASS"] = "short"
			p["rabbitmq"] = m
		},
		"rabbitmq memory flag": func(p map[string]any) {
			m := rabbitParams(true)
			m["memory"] = "--privileged"
			p["rabbitmq"] = m
		},
	}
	for name, mutate := range cases {
		d := newScript()
		if _, err := Default(d)["environment.ensure@1"](context.Background(), ensureParams(t, mutate), &nopReporter{}); err == nil {
			t.Errorf("%s: expected refusal", name)
		}
		if d.called("run") || d.called("rm") {
			t.Errorf("%s: touched docker before validating: %v", name, d.calls)
		}
	}
}

func TestEnsureWillNotReplaceAnotherSitesContainer(t *testing.T) {
	d := newScript()
	d.labels["lifna-acme-main"] = `{"lifna.site":"intruder"}`
	_, err := Default(d)["environment.ensure@1"](context.Background(), ensureParams(t, nil), &nopReporter{})
	if err == nil || d.called("rm") {
		t.Fatalf("err %v calls %v", err, d.calls)
	}
}

func TestEnsureReportsMissingDocroot(t *testing.T) {
	PollInterval = 0
	d := newScript()
	d.docroot = ""
	_, err := Default(d)["environment.ensure@1"](context.Background(), ensureParams(t, nil), &nopReporter{})
	if err == nil || !strings.Contains(err.Error(), "document root") {
		t.Fatalf("err %v", err)
	}
}

func TestStartAndStop(t *testing.T) {
	PollInterval = 0
	d := newScript()
	params := ensureParams(t, nil)
	if _, err := Default(d)["environment.start@1"](context.Background(), params, &nopReporter{}); err == nil {
		t.Fatal("expected start of a missing container to fail")
	}
	res, err := Default(d)["environment.stop@1"](context.Background(), params, &nopReporter{})
	if err != nil || res["existed"] != false {
		t.Fatalf("stop missing: %v %v", res, err)
	}

	d.labels["lifna-acme-main"] = `{"lifna.site":"acme"}`
	d.labels["lifna-acme-redis"] = `{"lifna.site":"acme","lifna.redis_auth":"1","lifna.redis_image":"valkey/valkey:9-alpine"}`
	if _, err := Default(d)["environment.start@1"](context.Background(), params, &nopReporter{}); err != nil {
		t.Fatal(err)
	}
	if !d.called("start lifna-acme-redis") || !d.called("start lifna-acme-main") {
		t.Fatalf("calls %v", d.calls)
	}
	if _, err := Default(d)["environment.stop@1"](context.Background(), params, &nopReporter{}); err != nil || !d.called("stop lifna-acme-main") {
		t.Fatalf("stop: %v %v", err, d.calls)
	}
}

func TestRemoveOnlyTouchesTheNamedSite(t *testing.T) {
	h := Default(newScript())["resources.remove@1"]
	for _, bad := range []string{
		`{"site":"acme","containers":["lifna-other-main"]}`,
		`{"site":"acme","volumes":["lifna-other-main-data"]}`,
		`{"site":"acme","volumes":["/var/lib"]}`,
	} {
		if _, err := h(context.Background(), json.RawMessage(bad), &nopReporter{}); err == nil {
			t.Errorf("expected refusal for %s", bad)
		}
	}

	d := newScript()
	d.labels["lifna-acme-main"] = `{"lifna.site":"acme"}`
	res, err := Default(d)["resources.remove@1"](context.Background(), json.RawMessage(`{"site":"acme","containers":["lifna-acme-main","lifna-acme-redis"],"volumes":["lifna-acme-main-7-data"]}`), &nopReporter{})
	if err != nil {
		t.Fatal(err)
	}
	if got := res["removed"].([]string); len(got) != 2 || !d.called("rm -f lifna-acme-main") || !d.called("volume rm -f lifna-acme-main-7-data") {
		t.Fatalf("removed %v calls %v", got, d.calls)
	}
}

func TestRemoveRefusesAVolumeLabelledForAnotherSite(t *testing.T) {
	d := newScript()
	d.labels["lifna-acme-shop-main"] = `{"lifna.site":"acme"}`
	d.volumeLabels = map[string]string{"lifna-acme-shop-main-9-data": `{"lifna.site":"acme-shop"}`}
	params := `{"site":"acme","containers":["lifna-acme-shop-main"],"volumes":["lifna-acme-shop-main-9-data"]}`
	if _, err := Default(d)["resources.remove@1"](context.Background(), json.RawMessage(params), &nopReporter{}); err == nil {
		t.Fatal("expected refusal")
	}
	if d.called("rm -f lifna-acme-shop-main") || d.called("volume rm -f lifna-acme-shop-main-9-data") {
		t.Fatalf("something was removed: %v", d.calls)
	}

	d.volumeLabels["lifna-acme-shop-main-9-data"] = "null"
	if _, err := Default(d)["resources.remove@1"](context.Background(), json.RawMessage(params), &nopReporter{}); err != nil {
		t.Fatalf("an unlabelled volume should still be removed: %v", err)
	}
}

func TestDrushReturnsExitCodeAndOutput(t *testing.T) {
	d := newScript()
	d.labels["lifna-acme-main"] = `{"lifna.site":"acme"}`
	d.drushExit = 1
	d.drushOut = "Drupal is not installed"
	res, err := Default(d)["environment.drush@1"](context.Background(), json.RawMessage(`{"site":"acme","container":"lifna-acme-main","command":"status --field=bootstrap"}`), &nopReporter{})
	if err != nil || res["exit_code"] != 1 || res["output"] != "Drupal is not installed" {
		t.Fatalf("%v %v", res, err)
	}
	if !d.called("exec -u www-data -w /var/www/html lifna-acme-main sh -lc vendor/bin/drush status --field=bootstrap") {
		t.Fatalf("calls %v", d.calls)
	}
	if _, err := Default(d)["environment.drush@1"](context.Background(), json.RawMessage(`{"site":"acme","container":"lifna-other-main","command":"st"}`), &nopReporter{}); err == nil {
		t.Fatal("expected cross-site drush to be refused")
	}
}

func meiliParams(enabled bool) map[string]any {
	m := map[string]any{
		"enabled":   enabled,
		"container": "lifna-acme-main-meilisearch",
		"volume":    "lifna-acme-main-7-meilisearch-data",
	}
	if enabled {
		m["image"] = "getmeili/meilisearch:v1.60.1"
		m["memory"] = "512m"
		m["env"] = map[string]string{"MEILI_ENV": "production", "MEILI_MASTER_KEY": "meili-master-key-0123456789"}
	}
	return m
}

func TestEnsureRunsPrivateMeilisearchWithKeyInEnvFile(t *testing.T) {
	PollInterval = 0
	d := newScript()
	params := ensureParams(t, func(p map[string]any) { p["meilisearch"] = meiliParams(true) })
	if _, err := Default(d)["environment.ensure@1"](context.Background(), params, &nopReporter{}); err != nil {
		t.Fatal(err)
	}
	if !d.called("volume create --label lifna.site=acme lifna-acme-main-7-meilisearch-data") {
		t.Fatalf("no index volume: %v", d.calls)
	}
	var run string
	for _, c := range d.calls {
		if strings.HasPrefix(c, "run -d --name lifna-acme-main-meilisearch ") {
			run = c
		}
	}
	if !strings.Contains(run, "--network lifna-acme-net --memory 512m") || !strings.Contains(run, "-v lifna-acme-main-7-meilisearch-data:/meili_data getmeili/meilisearch:v1.60.1") {
		t.Fatalf("meilisearch run %q", run)
	}
	if strings.Contains(run, " -p ") || strings.Contains(run, "--publish") || strings.Contains(run, "meili-master-key") {
		t.Fatalf("meilisearch must not publish ports or carry its key in args: %q", run)
	}
	if !strings.Contains(d.envFile, "MEILI_MASTER_KEY=meili-master-key-0123456789\n") {
		t.Fatalf("env file %q", d.envFile)
	}
}

func TestEnsureKeepsMeilisearchOnTheSameImage(t *testing.T) {
	PollInterval = 0
	d := newScript()
	d.labels["lifna-acme-main-meilisearch"] = `{"lifna.site":"acme","lifna.meilisearch_image":"getmeili/meilisearch:v1.60.1"}`
	params := ensureParams(t, func(p map[string]any) { p["meilisearch"] = meiliParams(true) })
	if _, err := Default(d)["environment.ensure@1"](context.Background(), params, &nopReporter{}); err != nil {
		t.Fatal(err)
	}
	if !d.called("start lifna-acme-main-meilisearch") || d.called("rm -f lifna-acme-main-meilisearch") {
		t.Fatalf("calls %v", d.calls)
	}
	if !d.called("update --memory 512m --memory-swap 512m lifna-acme-main-meilisearch") {
		t.Fatalf("a running search engine must take the current memory limit: %v", d.calls)
	}
}

func TestEnsureRemovesMeilisearchWhenTurnedOff(t *testing.T) {
	PollInterval = 0
	d := newScript()
	d.labels["lifna-acme-main-meilisearch"] = `{"lifna.site":"acme"}`
	params := ensureParams(t, func(p map[string]any) { p["meilisearch"] = meiliParams(false) })
	if _, err := Default(d)["environment.ensure@1"](context.Background(), params, &nopReporter{}); err != nil {
		t.Fatal(err)
	}
	if !d.called("rm -f lifna-acme-main-meilisearch") || !d.called("volume rm -f lifna-acme-main-7-meilisearch-data") || d.called("run -d --name lifna-acme-main-meilisearch") {
		t.Fatalf("calls %v", d.calls)
	}
}

func TestStopAlsoStopsMeilisearch(t *testing.T) {
	d := newScript()
	d.labels["lifna-acme-main"] = `{"lifna.site":"acme"}`
	d.labels["lifna-acme-main-meilisearch"] = `{"lifna.site":"acme"}`
	if _, err := Default(d)["environment.stop@1"](context.Background(), ensureParams(t, nil), &nopReporter{}); err != nil {
		t.Fatal(err)
	}
	if !d.called("stop lifna-acme-main-meilisearch") {
		t.Fatalf("calls %v", d.calls)
	}
}

func rabbitParams(enabled bool) map[string]any {
	m := map[string]any{
		"enabled":   enabled,
		"container": "lifna-acme-main-rabbitmq",
		"volume":    "lifna-acme-main-7-rabbitmq-data",
	}
	if enabled {
		m["image"] = "rabbitmq:4.4-alpine"
		m["memory"] = "512m"
		m["env"] = map[string]string{
			"RABBITMQ_DEFAULT_USER":               "lifna",
			"RABBITMQ_DEFAULT_PASS":               "rabbit-password-0123456789",
			"RABBITMQ_SERVER_ADDITIONAL_ERL_ARGS": "-rabbit total_memory_available_override_value 536870912",
		}
	}
	return m
}

func TestEnsureRunsPrivateRabbitmqWithFixedHostnameAndPasswordInEnvFile(t *testing.T) {
	PollInterval = 0
	d := newScript()
	params := ensureParams(t, func(p map[string]any) { p["rabbitmq"] = rabbitParams(true) })
	if _, err := Default(d)["environment.ensure@1"](context.Background(), params, &nopReporter{}); err != nil {
		t.Fatal(err)
	}
	if !d.called("volume create --label lifna.site=acme lifna-acme-main-7-rabbitmq-data") {
		t.Fatalf("no data volume: %v", d.calls)
	}
	var run string
	for _, c := range d.calls {
		if strings.HasPrefix(c, "run -d --name lifna-acme-main-rabbitmq ") {
			run = c
		}
	}
	if !strings.Contains(run, "--hostname rabbitmq") || !strings.Contains(run, "--network lifna-acme-net --memory 512m") || !strings.Contains(run, "-v lifna-acme-main-7-rabbitmq-data:/var/lib/rabbitmq rabbitmq:4.4-alpine") {
		t.Fatalf("rabbitmq run %q", run)
	}
	if strings.Contains(run, " -p ") || strings.Contains(run, "--publish") || strings.Contains(run, "rabbit-password") {
		t.Fatalf("rabbitmq must not publish ports or carry its password in args: %q", run)
	}
	if !strings.Contains(d.envFile, "RABBITMQ_DEFAULT_PASS=rabbit-password-0123456789\n") {
		t.Fatalf("env file %q", d.envFile)
	}
}

func TestEnsureKeepsRabbitmqOnTheSameImage(t *testing.T) {
	PollInterval = 0
	d := newScript()
	d.labels["lifna-acme-main-rabbitmq"] = `{"lifna.site":"acme","lifna.rabbitmq_image":"rabbitmq:4.4-alpine"}`
	params := ensureParams(t, func(p map[string]any) { p["rabbitmq"] = rabbitParams(true) })
	if _, err := Default(d)["environment.ensure@1"](context.Background(), params, &nopReporter{}); err != nil {
		t.Fatal(err)
	}
	if !d.called("start lifna-acme-main-rabbitmq") || d.called("rm -f lifna-acme-main-rabbitmq") {
		t.Fatalf("calls %v", d.calls)
	}
}

func TestEnsureRemovesRabbitmqWhenTurnedOff(t *testing.T) {
	PollInterval = 0
	d := newScript()
	d.labels["lifna-acme-main-rabbitmq"] = `{"lifna.site":"acme"}`
	params := ensureParams(t, func(p map[string]any) { p["rabbitmq"] = rabbitParams(false) })
	if _, err := Default(d)["environment.ensure@1"](context.Background(), params, &nopReporter{}); err != nil {
		t.Fatal(err)
	}
	if !d.called("rm -f lifna-acme-main-rabbitmq") || !d.called("volume rm -f lifna-acme-main-7-rabbitmq-data") || d.called("run -d --name lifna-acme-main-rabbitmq") {
		t.Fatalf("calls %v", d.calls)
	}
}

func TestStopAlsoStopsRabbitmq(t *testing.T) {
	d := newScript()
	d.labels["lifna-acme-main"] = `{"lifna.site":"acme"}`
	d.labels["lifna-acme-main-rabbitmq"] = `{"lifna.site":"acme"}`
	if _, err := Default(d)["environment.stop@1"](context.Background(), ensureParams(t, nil), &nopReporter{}); err != nil {
		t.Fatal(err)
	}
	if !d.called("stop lifna-acme-main-rabbitmq") {
		t.Fatalf("calls %v", d.calls)
	}
}

func routingParams(p map[string]any) {
	p["routing"] = map[string]string{"image": "traefik:v3.6", "acme_email": "ops@example.com"}
}

func TestEnsureServesEnvironmentThroughTheRouter(t *testing.T) {
	PollInterval = 0
	d := newScript()
	if _, err := Default(d)["environment.ensure@1"](context.Background(), ensureParams(t, routingParams), &nopReporter{}); err != nil {
		t.Fatal(err)
	}
	if !d.called("run -d --name lifna-router --restart unless-stopped --label lifna.role=router --label lifna.router_image=traefik:v3.6 -p 80:80 -p 443:443") {
		t.Fatalf("router not started: %v", d.calls)
	}
	if !d.called("network connect lifna-acme-net lifna-router") {
		t.Fatalf("router not on the site network: %v", d.calls)
	}
	for _, c := range d.calls {
		if strings.HasPrefix(c, "run -d --name lifna-router") && (!strings.Contains(c, "acme.email=ops@example.com") || !strings.Contains(c, "exposedbydefault=false")) {
			t.Fatalf("router flags: %s", c)
		}
		if strings.HasPrefix(c, "run -d --name lifna-acme-main") && !strings.Contains(c, "--label traefik.docker.network=lifna-acme-net") {
			t.Fatalf("environment doesn't name its network for the router: %s", c)
		}
	}
}

func TestEnsureReusesARunningRouter(t *testing.T) {
	PollInterval = 0
	d := newScript()
	d.labels[RouterContainer] = `{"lifna.role":"router","lifna.router_image":"traefik:v3.6"}`
	if _, err := Default(d)["environment.ensure@1"](context.Background(), ensureParams(t, routingParams), &nopReporter{}); err != nil {
		t.Fatal(err)
	}
	if d.called("run -d --name lifna-router") || !d.called("start lifna-router") {
		t.Fatalf("calls %v", d.calls)
	}
}

func TestEnsureWillNotTakeOverAForeignRouterName(t *testing.T) {
	PollInterval = 0
	d := newScript()
	d.labels[RouterContainer] = `{"app":"something-else"}`
	if _, err := Default(d)["environment.ensure@1"](context.Background(), ensureParams(t, routingParams), &nopReporter{}); err == nil {
		t.Fatal("expected refusal")
	}
	if d.called("rm -f lifna-router") || d.called("run -d --name lifna-acme-main") {
		t.Fatalf("calls %v", d.calls)
	}
}

func TestEnsureWithoutRoutingLeavesTheRouterAlone(t *testing.T) {
	PollInterval = 0
	d := newScript()
	if _, err := Default(d)["environment.ensure@1"](context.Background(), ensureParams(t, nil), &nopReporter{}); err != nil {
		t.Fatal(err)
	}
	if d.called("run -d --name lifna-router") || d.called("network connect") {
		t.Fatalf("calls %v", d.calls)
	}
}

func TestEnsureMountsTheGitMirrorReadOnlyWithoutCredentials(t *testing.T) {
	PollInterval = 0
	d := newScript()
	params := ensureParams(t, func(p map[string]any) {
		p["git"] = map[string]string{"mirror_volume": "lifna-acme-main-7-git", "url": "https://github.com/acme/site.git", "branch": "main"}
	})
	if _, err := Default(d)["environment.ensure@1"](context.Background(), params, &nopReporter{}); err != nil {
		t.Fatal(err)
	}
	if !d.called("run -d --name lifna-acme-main") || !strings.Contains(strings.Join(d.calls, "\n"), "-v lifna-acme-main-7-git:/var/lib/lifna-git:ro") {
		t.Fatalf("mirror not mounted read-only: %v", d.calls)
	}
	for _, want := range []string{"LIFNA_GIT_MIRROR=/var/lib/lifna-git\n", "LIFNA_GIT_URL=https://github.com/acme/site.git\n", "LIFNA_GIT_BRANCH=main\n"} {
		if !strings.Contains(d.envFile, want) {
			t.Fatalf("env file %q lacks %q", d.envFile, want)
		}
	}
}

func TestEnsureRefusesUnsafeGitParams(t *testing.T) {
	cases := map[string]map[string]string{
		"another site's mirror": {"mirror_volume": "lifna-other-main-git", "url": "https://github.com/a/b.git", "branch": "main"},
		"tenant volume":         {"mirror_volume": "lifna-acme-main-7-data", "url": "https://github.com/a/b.git", "branch": "main"},
		"credentials in url":    {"mirror_volume": "lifna-acme-main-git", "url": "https://user:pw@github.com/a/b.git", "branch": "main"},
		"local path":            {"mirror_volume": "lifna-acme-main-git", "url": "file:///etc", "branch": "main"},
		"option as branch":      {"mirror_volume": "lifna-acme-main-git", "url": "https://github.com/a/b.git", "branch": "--upload-pack=x"},
		"dotdot branch":         {"mirror_volume": "lifna-acme-main-git", "url": "https://github.com/a/b.git", "branch": "a/../b"},
	}
	for name, git := range cases {
		d := newScript()
		params := ensureParams(t, func(p map[string]any) { p["git"] = git })
		if _, err := Default(d)["environment.ensure@1"](context.Background(), params, &nopReporter{}); err == nil {
			t.Errorf("%s: expected refusal", name)
		}
		if d.called("run") {
			t.Errorf("%s: ran a container before validating", name)
		}
	}
}

func TestEnsurePullsATaggedRunnerBeforeReplacingTheContainer(t *testing.T) {
	PollInterval = 0
	d := newScript()
	if _, err := Default(d)["environment.ensure@1"](context.Background(), ensureParams(t, nil), &nopReporter{}); err != nil {
		t.Fatal(err)
	}
	pull, rm := -1, -1
	for i, c := range d.calls {
		if c == "pull -q ghcr.io/lifnaio/drupal-runner:php8.3" && pull < 0 {
			pull = i
		}
		if c == "rm -f lifna-acme-main" && rm < 0 {
			rm = i
		}
	}
	if pull < 0 || rm < 0 || pull > rm {
		t.Fatalf("expected a pull before the old container is removed: %v", d.calls)
	}
}

func TestEnsurePullsADigestPinnedRunnerBeforeReplacingTheContainer(t *testing.T) {
	PollInterval = 0
	d := newScript()
	pinned := "ghcr.io/lifnaio/drupal-runner:8.4@sha256:" + strings.Repeat("a", 64)
	byDigest := "ghcr.io/lifnaio/drupal-runner@sha256:" + strings.Repeat("a", 64)
	if _, err := Default(d)["environment.ensure@1"](context.Background(), ensureParams(t, func(p map[string]any) { p["image"] = pinned }), &nopReporter{}); err != nil {
		t.Fatal(err)
	}
	pull, rm, run := -1, -1, -1
	for i, c := range d.calls {
		switch {
		case c == "pull -q "+byDigest && pull < 0:
			pull = i
		case c == "rm -f lifna-acme-main" && rm < 0:
			rm = i
		case strings.HasPrefix(c, "run -d --name lifna-acme-main") && run < 0:
			run = i
			if !strings.HasSuffix(c, "--pull=never "+pinned) && !strings.Contains(c, "--pull=never --env-file") {
				t.Fatalf("container not started from the verified local image: %s", c)
			}
		}
	}
	if pull < 0 || rm < 0 || run < 0 || pull > rm || rm > run {
		t.Fatalf("expected pull, then remove, then run: %v", d.calls)
	}
}

func TestEnsureKeepsTheOldContainerWhenAPinnedImageCannotBePulled(t *testing.T) {
	PollInterval = 0
	d := &failingPull{scriptDocker: newScript()}
	d.labels["lifna-acme-main"] = `{"lifna.site":"acme"}`
	pinned := "ghcr.io/lifnaio/drupal-runner:8.4@sha256:" + strings.Repeat("b", 64)
	_, err := Default(d)["environment.ensure@1"](context.Background(), ensureParams(t, func(p map[string]any) { p["image"] = pinned }), &nopReporter{})
	if err == nil || !strings.Contains(err.Error(), "could not pull") {
		t.Fatalf("expected a pull failure, got %v", err)
	}
	if d.called("rm -f lifna-acme-main") || d.called("run -d --name lifna-acme-main") {
		t.Fatalf("touched the running environment: %v", d.calls)
	}
}

func TestEnsureKeepsTheOldContainerWhenATagIsNeitherPullableNorCached(t *testing.T) {
	PollInterval = 0
	d := &failingPull{scriptDocker: newScript()}
	d.labels["lifna-acme-main"] = `{"lifna.site":"acme"}`
	_, err := Default(d)["environment.ensure@1"](context.Background(), ensureParams(t, nil), &nopReporter{})
	if err == nil || !strings.Contains(err.Error(), "no copy") {
		t.Fatalf("expected a missing image error, got %v", err)
	}
	if d.called("rm -f lifna-acme-main") {
		t.Fatalf("removed the running environment: %v", d.calls)
	}
}

func TestEnsureRefusesAnImageForAnotherPlatform(t *testing.T) {
	PollInterval = 0
	d := newScript()
	pinned := "ghcr.io/lifnaio/drupal-runner@sha256:" + strings.Repeat("c", 64)
	d.images[pinned] = `{"Id":"sha256:x","RepoDigests":["` + pinned + `"],"Os":"linux","Architecture":"mips"}`
	_, err := Default(d)["environment.ensure@1"](context.Background(), ensureParams(t, func(p map[string]any) { p["image"] = pinned }), &nopReporter{})
	if err == nil || !strings.Contains(err.Error(), "built for linux/mips") || d.called("rm -f lifna-acme-main") {
		t.Fatalf("err %v calls %v", err, d.calls)
	}
}

func TestEnsureStartsFromTheLocalCopyWhenThePullFails(t *testing.T) {
	PollInterval = 0
	d := &failingPull{scriptDocker: newScript()}
	d.images["ghcr.io/lifnaio/drupal-runner:php8.3"] = imageJSON("ghcr.io/lifnaio/drupal-runner:php8.3")
	d.images["valkey/valkey:9-alpine"] = imageJSON("valkey/valkey:9-alpine")
	rep := &nopReporter{}
	if _, err := Default(d)["environment.ensure@1"](context.Background(), ensureParams(t, nil), rep); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(rep.logs, "\n"), "could not pull") || !d.called("run -d --name lifna-acme-main") {
		t.Fatalf("logs %v calls %v", rep.logs, d.calls)
	}
}

type failingPull struct{ *scriptDocker }

func (f *failingPull) Run(ctx context.Context, args ...string) ([]byte, error) {
	if args[0] == "pull" {
		f.calls = append(f.calls, strings.Join(args, " "))
		return nil, errors.New("registry unreachable")
	}
	return f.scriptDocker.Run(ctx, args...)
}

func TestRedisSidecarOnAnOldImageIsReplaced(t *testing.T) {
	PollInterval = 0
	d := newScript()
	params := ensureParams(t, nil)
	d.labels["lifna-acme-main"] = `{"lifna.site":"acme"}`
	d.labels["lifna-acme-redis"] = `{"lifna.site":"acme","lifna.redis_auth":"1"}`
	if _, err := Default(d)["environment.start@1"](context.Background(), params, &nopReporter{}); err != nil {
		t.Fatal(err)
	}
	if !d.called("rm -f lifna-acme-redis") || !d.called("run -d --name lifna-acme-redis") || d.called("start lifna-acme-redis") {
		t.Fatalf("expected the Redis sidecar to be recreated, calls %v", d.calls)
	}
	var run string
	for _, c := range d.calls {
		if strings.HasPrefix(c, "run -d --name lifna-acme-redis") {
			run = c
		}
	}
	if !strings.Contains(run, "lifna.redis_image=valkey/valkey:9-alpine") || !strings.Contains(run, "valkey/valkey:9-alpine sh -c") || !strings.Contains(run, "command -v valkey-server || command -v redis-server") {
		t.Fatalf("redis run: %s", run)
	}

	d.calls = nil
	if _, err := Default(d)["environment.start@1"](context.Background(), params, &nopReporter{}); err != nil {
		t.Fatal(err)
	}
	if !d.called("start lifna-acme-redis") || d.called("rm -f lifna-acme-redis") {
		t.Fatalf("expected the current sidecar to be started as it is, calls %v", d.calls)
	}
}

func oldRedisSidecar(d *scriptDocker) {
	d.labels["lifna-acme-main"] = `{"lifna.site":"acme"}`
	d.labels["lifna-acme-redis"] = `{"lifna.site":"acme","lifna.redis_auth":"1","lifna.redis_image":"redis:7-alpine"}`
}

func indexOfCall(d *scriptDocker, prefix string) int {
	for i, c := range d.calls {
		if strings.HasPrefix(c, prefix) {
			return i
		}
	}
	return -1
}

func TestRedisReplacementPullsTheNewImageBeforeTouchingTheOldSidecar(t *testing.T) {
	PollInterval = 0
	d := newScript()
	oldRedisSidecar(d)
	if _, err := Default(d)["environment.start@1"](context.Background(), ensureParams(t, nil), &nopReporter{}); err != nil {
		t.Fatal(err)
	}
	pull, stop, run, ping, rm := indexOfCall(d, "pull -q valkey/valkey:9-alpine"), indexOfCall(d, "stop lifna-acme-redis"),
		indexOfCall(d, "run -d --name lifna-acme-redis"), indexOfCall(d, "exec lifna-acme-redis sh -c"), indexOfCall(d, "rm -f lifna-acme-redis--prev")
	if pull < 0 || stop < pull || run < stop || ping < run || rm < ping {
		t.Fatalf("expected pull, stop, run, ping, remove previous in that order: %v", d.calls)
	}
	if !strings.Contains(d.calls[run], "--pull=never") || strings.Contains(strings.Join(d.calls, "\n"), "0123456789abcdef0123") {
		t.Fatalf("run must not pull and the password must stay out of argv: %v", d.calls)
	}
}

func TestRedisReplacementKeepsTheOldSidecarWhenTheRegistryIsDown(t *testing.T) {
	PollInterval = 0
	d := newScript()
	oldRedisSidecar(d)
	d.failPull["valkey/valkey:9-alpine"] = true
	rep := &nopReporter{}
	if _, err := Default(d)["environment.start@1"](context.Background(), ensureParams(t, nil), rep); err != nil {
		t.Fatal(err)
	}
	if d.called("stop lifna-acme-redis") || d.called("rename") || d.called("run -d --name lifna-acme-redis") || !d.called("start lifna-acme-redis") {
		t.Fatalf("the old sidecar should keep serving untouched: %v", d.calls)
	}
	if !strings.Contains(strings.Join(rep.logs, "\n"), "keeping the current cache sidecar") {
		t.Fatalf("logs %v", rep.logs)
	}
}

func TestRedisReplacementUsesACachedCopyWhenTheRegistryIsDown(t *testing.T) {
	PollInterval = 0
	d := newScript()
	oldRedisSidecar(d)
	d.failPull["valkey/valkey:9-alpine"] = true
	d.images["valkey/valkey:9-alpine"] = imageJSON("valkey/valkey:9-alpine")
	if _, err := Default(d)["environment.start@1"](context.Background(), ensureParams(t, nil), &nopReporter{}); err != nil {
		t.Fatal(err)
	}
	if !d.called("run -d --name lifna-acme-redis") {
		t.Fatalf("expected the cached image to be used: %v", d.calls)
	}
}

func TestRedisReplacementRollsBackWhenTheNewSidecarCannotStart(t *testing.T) {
	PollInterval = 0
	d := newScript()
	oldRedisSidecar(d)
	d.failRunFor = "lifna-acme-redis"
	_, err := Default(d)["environment.start@1"](context.Background(), ensureParams(t, nil), &nopReporter{})
	if err == nil || !strings.Contains(err.Error(), "rolled back") {
		t.Fatalf("err %v", err)
	}
	if !d.called("rename lifna-acme-redis--prev lifna-acme-redis") || indexOfCall(d, "start lifna-acme-redis") < indexOfCall(d, "rename lifna-acme-redis--prev") {
		t.Fatalf("expected the old sidecar back under its name and started: %v", d.calls)
	}
	if !strings.Contains(d.labels["lifna-acme-redis"], "redis:7-alpine") {
		t.Fatalf("the restored sidecar should be the old one: %s", d.labels["lifna-acme-redis"])
	}
}

func TestRedisReplacementRollsBackWhenTheNewSidecarFailsItsHealthCheck(t *testing.T) {
	PollInterval = 0
	RedisHealthTimeout = 0
	defer func() { RedisHealthTimeout = 30 * time.Second }()
	d := newScript()
	oldRedisSidecar(d)
	d.pingReply = "NOAUTH Authentication required."
	_, err := Default(d)["environment.start@1"](context.Background(), ensureParams(t, nil), &nopReporter{})
	if err == nil || !strings.Contains(err.Error(), "authenticated PING") {
		t.Fatalf("err %v", err)
	}
	if !d.called("rm -f lifna-acme-redis") || !d.called("rename lifna-acme-redis--prev lifna-acme-redis") || !strings.Contains(d.labels["lifna-acme-redis"], "redis:7-alpine") {
		t.Fatalf("expected a rollback: %v", d.calls)
	}
}

func TestRedisReplacementRecoversFromAnInterruptedSwap(t *testing.T) {
	PollInterval = 0
	d := newScript()
	d.labels["lifna-acme-main"] = `{"lifna.site":"acme"}`
	d.labels["lifna-acme-redis--prev"] = `{"lifna.site":"acme","lifna.redis_auth":"1","lifna.redis_image":"valkey/valkey:9-alpine"}`
	if _, err := Default(d)["environment.start@1"](context.Background(), ensureParams(t, nil), &nopReporter{}); err != nil {
		t.Fatal(err)
	}
	if !d.called("rename lifna-acme-redis--prev lifna-acme-redis") || !d.called("start lifna-acme-redis") || d.called("run -d --name lifna-acme-redis") {
		t.Fatalf("expected the retained sidecar to be restored: %v", d.calls)
	}
}

func TestANewSidecarThatFailsItsHealthCheckIsReported(t *testing.T) {
	PollInterval = 0
	RedisHealthTimeout = 0
	defer func() { RedisHealthTimeout = 30 * time.Second }()
	d := newScript()
	d.labels["lifna-acme-main"] = `{"lifna.site":"acme"}`
	d.pingReply = "Could not connect"
	_, err := Default(d)["environment.start@1"](context.Background(), ensureParams(t, nil), &nopReporter{})
	if err == nil || !strings.Contains(err.Error(), "starting the cache sidecar") {
		t.Fatalf("err %v", err)
	}
}
