//go:build integration

// Disposable Docker integration test for environment.refresh-runner. It needs a Docker daemon
// and pulls php:8.2-cli-alpine, php:8.3-cli-alpine and registry:2. Run with:
//
//	go test -tags integration -run Integration -v ./internal/ops/
package ops

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const itPrefix = "lifna-itest"

// curlShim answers the few curl invocations the Pod makes, so the test image needs no packages.
const curlShim = `#!/usr/local/bin/php
<?php
$out = null; $fmt = ''; $headers = []; $url = '';
for ($i = 1; $i < $argc; $i++) {
    $a = $argv[$i];
    if ($a === '-o') { $out = $argv[++$i]; } elseif ($a === '-w') { $fmt = $argv[++$i]; }
    elseif ($a === '-H') { $headers[] = $argv[++$i]; } elseif ($a === '--max-time') { $i++; }
    elseif ($a[0] !== '-') { $url = $a; }
}
$ctx = stream_context_create(['http' => ['ignore_errors' => true, 'follow_location' => 0, 'header' => implode("\r\n", $headers), 'timeout' => 5]]);
$body = @file_get_contents($url, false, $ctx);
if ($body === false) { fwrite(STDERR, "curl: connection failed\n"); exit(7); }
$code = 0; $loc = '';
foreach ($http_response_header as $h) {
    if (preg_match('#^HTTP/\S+ (\d+)#', $h, $m)) { $code = (int) $m[1]; }
    if (stripos($h, 'Location:') === 0) { $loc = trim(substr($h, 9)); }
}
if ($out === null) { echo $body; }
echo strtr($fmt, ['%{http_code}' => $code, '%{redirect_url}' => $loc]);
exit(str_contains(implode(' ', $argv), '-f') && $code >= 400 ? 22 : 0);
`

// router stands in for Apache + Drupal: it serves the docroot, and an image built with
// LIFNA_FAIL=1 answers every page with a 500, like a runner that breaks the site.
const router = `<?php
if (getenv('LIFNA_FAIL') === '1' && $_SERVER['REQUEST_URI'] !== '/lifna-healthz') { http_response_code(500); echo 'broken'; return true; }
if ($_SERVER['REQUEST_URI'] === '/lifna-healthz') { echo "ok\n"; return true; }
echo 'Drupal ' . PHP_VERSION; return true;
`

const dockerfile = `ARG BASE
FROM ${BASE}
ARG FAIL=0
ENV LIFNA_FAIL=${FAIL}
COPY curl /usr/local/bin/curl
COPY router.php /router.php
RUN chmod +x /usr/local/bin/curl
HEALTHCHECK --interval=1s --timeout=3s --retries=30 CMD curl -fsS -o /dev/null http://localhost/lifna-healthz || exit 1
CMD ["php", "-S", "0.0.0.0:80", "-t", "/var/www/html/web", "/router.php"]
`

func sh(t *testing.T, args ...string) string {
	t.Helper()
	out, err := exec.Command("docker", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("docker %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return strings.TrimSpace(string(out))
}

func shQuiet(args ...string) { _ = exec.Command("docker", args...).Run() }

// buildAndPush builds a runner image, pushes it to the local registry and returns the digest
// reference, then removes every local copy so the refresh has to pull it.
func buildAndPush(t *testing.T, ctxDir, base, tag string, fail bool) string {
	failArg := "0"
	if fail {
		failArg = "1"
	}
	ref := "localhost:5055/" + itPrefix + "/runner:" + tag
	sh(t, "build", "-q", "--build-arg", "BASE="+base, "--build-arg", "FAIL="+failArg, "-t", ref, ctxDir)
	sh(t, "push", "-q", ref)
	digests := sh(t, "image", "inspect", "--format", "{{json .RepoDigests}}", ref)
	var rd []string
	_ = json.Unmarshal([]byte(digests), &rd)
	if len(rd) == 0 {
		t.Fatalf("no digest for %s", ref)
	}
	return rd[0]
}

func TestIntegrationRefreshRunnerAgainstRealDocker(t *testing.T) {
	if os.Getenv("LIFNA_DOCKER_INTEGRATION") != "1" {
		t.Skip("set LIFNA_DOCKER_INTEGRATION=1 to run against the local Docker daemon")
	}
	PollInterval = time.Second
	HeartbeatInterval = 0
	d := CLI{}
	ctx := context.Background()
	site, env := "itest", "lifna-itest-main"
	network, volume := "lifna-itest-net", "lifna-itest-main-1-data"
	cleanup := func() {
		out, _ := exec.Command("docker", "ps", "-aq", "--filter", "label=lifna.site=itest").Output()
		for _, id := range strings.Fields(string(out)) {
			shQuiet("rm", "-f", id)
		}
		shQuiet("rm", "-f", itPrefix+"-registry", itPrefix+"-client")
		shQuiet("volume", "rm", "-f", volume)
		shQuiet("network", "rm", network)
	}
	cleanup()
	t.Cleanup(cleanup)

	sh(t, "run", "-d", "--name", itPrefix+"-registry", "-p", "127.0.0.1:5055:5000", "registry:2")
	time.Sleep(2 * time.Second)
	ctxDir := t.TempDir()
	for name, body := range map[string]string{"Dockerfile": dockerfile, "curl": curlShim, "router.php": router} {
		if err := os.WriteFile(filepath.Join(ctxDir, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	oldRef := buildAndPush(t, ctxDir, "php:8.2-cli-alpine", "old", false)
	newRef := buildAndPush(t, ctxDir, "php:8.3-cli-alpine", "new", false)
	badRef := buildAndPush(t, ctxDir, "php:8.3-cli-alpine", "bad", true)
	for _, tag := range []string{"new", "bad"} {
		shQuiet("rmi", "localhost:5055/"+itPrefix+"/runner:"+tag)
	}
	shQuiet("rmi", newRef)
	shQuiet("rmi", badRef)

	// A small installed "site" on the volume: composer.json, vendor/, a docroot and a drush stub.
	sh(t, "network", "create", "--label", "lifna.role=site-network", network)
	sh(t, "volume", "create", "--label", "lifna.site="+site, volume)
	sh(t, "run", "--rm", "-v", volume+":/var/www/html", "--entrypoint", "sh", oldRef, "-c",
		`cd /var/www/html && mkdir -p web/core web/sites/default vendor/bin && echo '{}' > composer.json && echo '<?php' > vendor/autoload.php && echo '<?php' > web/index.php &&
		 printf '<?php\n$settings = [];\n' > web/sites/default/settings.php && printf '#!/bin/sh\necho Successful\n' > vendor/bin/drush && chmod +x vendor/bin/drush && chown -R 82:82 /var/www/html`)

	spec := &envSpec{Site: site, Container: env, Volume: volume, Network: network, Image: oldRef,
		Labels: map[string]string{"lifna.site": site, "traefik.enable": "true", "traefik.docker.network": network},
		Env:    map[string]string{"LIFNA_SITE_NAME": "Integration", "SECRET_TOKEN": "s3cret-value"}, Limits: &limitsSpec{}}
	if err := spec.validate(true); err != nil {
		t.Fatal(err)
	}
	args, vars := containerArgs(spec, "run", "-d")
	if err := withEnvFile(vars, func(path string) error {
		_, err := d.Run(ctx, append(args, "--env-file", path, oldRef)...)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	origID := sh(t, "inspect", "--format", "{{.Id}}", env)
	sh(t, "run", "-d", "--name", itPrefix+"-client", "--network", network, "alpine:3.20", "sleep", "600")
	viaAlias := func() string {
		out, _ := exec.Command("docker", "exec", itPrefix+"-client", "wget", "-qO-", "-T", "5", "http://"+env+"/").CombinedOutput()
		return strings.TrimSpace(string(out))
	}
	deadline := time.Now().Add(60 * time.Second)
	for !strings.HasPrefix(viaAlias(), "Drupal 8.2.") {
		if time.Now().After(deadline) {
			logs, _ := exec.Command("docker", "logs", env).CombinedOutput()
			state, _ := exec.Command("docker", "inspect", "--format", "{{json .State}}", env).CombinedOutput()
			t.Fatalf("original never served: %q\n%s\n%s", viaAlias(), state, logs)
		}
		time.Sleep(time.Second)
	}

	dir := t.TempDir()
	h := Default(d, WithStateDir(dir))[RefreshRunnerCapability]
	params := func(image string) json.RawMessage {
		b, _ := json.Marshal(map[string]any{"site": site, "container": env, "volume": volume, "network": network, "image": image,
			"php_version": "8.3", "require_digest": true, "health_timeout_seconds": 60, "stable_seconds": 3, "stop_timeout_seconds": 5})
		return b
	}

	// A runner that breaks the site rolls back to the original container, by ID, under its name.
	res, err := h(ctx, params(badRef), &nopReporter{})
	if err == nil || res["outcome"] != OutcomeRolledBack {
		t.Fatalf("bad runner: %v %v", res, err)
	}
	if id := sh(t, "inspect", "--format", "{{.Id}} {{.State.Running}}", env); id != origID+" true" {
		t.Fatalf("original not restored: %s", id)
	}
	if got := viaAlias(); !strings.HasPrefix(got, "Drupal 8.2.") {
		t.Fatalf("network alias does not reach the restored original: %q", got)
	}
	if out := sh(t, "ps", "-a", "--filter", "label=lifna.site=itest", "--format", "{{.Names}}"); out != env {
		t.Fatalf("leftover containers after rollback: %q", out)
	}

	// A good runner replaces it, keeps the tenant's variables and is reachable by the same name.
	res, err = h(ctx, params(newRef), &nopReporter{})
	if err != nil || res["outcome"] != OutcomeUpdated {
		t.Fatalf("good runner: %v %v", res, err)
	}
	if got := viaAlias(); !strings.HasPrefix(got, "Drupal 8.3.") {
		t.Fatalf("network alias does not reach the replacement: %q", got)
	}
	newID := sh(t, "inspect", "--format", "{{.Id}}", env)
	if newID == origID || sh(t, "inspect", "--format", "{{.Image}}", env) != res["resulting_image_id"] {
		t.Fatalf("replacement %s not on %v", newID, res["resulting_image_id"])
	}
	envOut := sh(t, "inspect", "--format", "{{json .Config.Env}}", env)
	if !strings.Contains(envOut, "SECRET_TOKEN=s3cret-value") || !strings.Contains(envOut, "PHP_VERSION=8.3.") || strings.Contains(envOut, "PHP_VERSION=8.2.") {
		t.Fatalf("environment not carried over correctly: %s", envOut)
	}
	if out := sh(t, "ps", "-a", "--filter", "label=lifna.site=itest", "--format", "{{.Names}}"); out != env {
		t.Fatalf("leftover containers after commit: %q", out)
	}
	if out := sh(t, "run", "--rm", "-v", volume+":/v", "alpine:3.20", "sh", "-c", "ls -a /v"); strings.Contains(out, ".lifna-runner") {
		t.Fatalf("refresh files left on the volume: %s", out)
	}

	// Running it again is a no-op that still checks health.
	res, err = h(ctx, params(newRef), &nopReporter{})
	if err != nil || res["outcome"] != OutcomeAlreadyCurrent {
		t.Fatalf("second run: %v %v", res, err)
	}
}
