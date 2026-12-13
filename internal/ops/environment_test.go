package ops

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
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
}

func newScript() *scriptDocker {
	return &scriptDocker{labels: map[string]string{}, docroot: "/var/www/html/web", health: "healthy"}
}

func (s *scriptDocker) Run(_ context.Context, args ...string) ([]byte, error) {
	s.calls = append(s.calls, strings.Join(args, " "))
	switch args[0] {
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
		for i, a := range args {
			if a == "--env-file" {
				b, _ := os.ReadFile(args[i+1])
				s.envFile += string(b)
			}
			if a == "--name" {
				if args[i+1] == s.failRunFor {
					return nil, errors.New("docker run: image not found")
				}
				s.labels[args[i+1]] = `{"lifna.site":"acme","lifna.redis_auth":"1"}`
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
		"redis":        map[string]string{"container": "lifna-acme-redis", "image": "redis:7-alpine", "password": "0123456789abcdef0123"},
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
	d.labels["lifna-acme-redis"] = `{"lifna.site":"acme","lifna.redis_auth":"1"}`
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
