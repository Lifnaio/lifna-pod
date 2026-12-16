package ops

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestExecRunsArgvAsWwwDataWithEnvFileAndStdin(t *testing.T) {
	d := newScript()
	d.labels["lifna-acme-main"] = `{"lifna.site":"acme"}`
	raw := json.RawMessage(`{"site":"acme","container":"lifna-acme-main","argv":["composer","audit","--format=json"],"env":{"COMPOSER_NO_SECURITY_BLOCKING":"1"},"stdin":"SELECT 1;"}`)
	res, err := Default(d)["environment.exec@1"](context.Background(), raw, &nopReporter{})
	if err != nil {
		t.Fatal(err)
	}
	if res["exit_code"] != 0 || res["stdout_truncated"] != false {
		t.Fatalf("%v", res)
	}
	var execCall string
	for _, c := range d.calls {
		if strings.HasPrefix(c, "exec -i -u www-data -w /var/www/html --env-file ") {
			execCall = c
		}
	}
	if !strings.HasSuffix(execCall, " lifna-acme-main composer audit --format=json") {
		t.Fatalf("calls %v", d.calls)
	}
	if d.stdin != "SELECT 1;" || !strings.Contains(d.envFile, "COMPOSER_NO_SECURITY_BLOCKING=1") || !strings.Contains(d.envFile, "HOME=/tmp") {
		t.Fatalf("stdin %q env %q", d.stdin, d.envFile)
	}
}

func TestExecRefusesOtherSitesAndBadInput(t *testing.T) {
	d := newScript()
	d.labels["lifna-acme-main"] = `{"lifna.site":"acme"}`
	d.labels["lifna-other-main"] = `{"lifna.site":"other"}`
	for name, raw := range map[string]string{
		"other site's container": `{"site":"acme","container":"lifna-other-main","argv":["id"]}`,
		"container not owned":    `{"site":"acme","container":"lifna-acme-x","argv":["id"]}`,
		"empty argv":             `{"site":"acme","container":"lifna-acme-main","argv":[]}`,
		"docker flag as program": `{"site":"acme","container":"lifna-acme-main","argv":["--privileged","id"]}`,
		"bad env key":            `{"site":"acme","container":"lifna-acme-main","argv":["id"],"env":{"ld_preload":"x"}}`,
		"newline in env value":   `{"site":"acme","container":"lifna-acme-main","argv":["id"],"env":{"A":"x\ny"}}`,
	} {
		if _, err := Default(d)["environment.exec@1"](context.Background(), json.RawMessage(raw), &nopReporter{}); err == nil {
			t.Errorf("%s: expected refusal", name)
		}
	}
}

func pushParams(mutate func(map[string]any)) json.RawMessage {
	p := map[string]any{
		"site": "acme", "volume": "lifna-acme-main-data", "mirror": "lifna-acme-main-git",
		"image": "ghcr.io/lifnaio/drupal-runner:8.4", "url": "https://github.com/acme/site.git",
		"token": "ghs_secret123", "source": "pilot/security/run-1", "destination": "pilot/security/run-1",
	}
	if mutate != nil {
		mutate(p)
	}
	b, _ := json.Marshal(p)
	return b
}

func TestPushCollectsFromReadOnlyCheckoutAndPushesFromMirror(t *testing.T) {
	d := newScript()
	res, err := Default(d)["git.push@1"](context.Background(), pushParams(nil), &nopReporter{})
	if err != nil || res["pushed"] != true {
		t.Fatalf("%v %v", res, err)
	}
	joined := strings.Join(d.calls, "\n")
	if !strings.Contains(joined, "-v lifna-acme-main-data:/var/www/html:ro -v lifna-acme-main-git:/var/lib/lifna-git --entrypoint git ghcr.io/lifnaio/drupal-runner:8.4 -c core.hooksPath=/dev/null -C /var/lib/lifna-git -c safe.directory=* fetch --no-tags /var/www/html +refs/heads/pilot/security/run-1:refs/lifna-push/pilot/security/run-1") {
		t.Fatalf("calls %v", d.calls)
	}
	if !strings.Contains(joined, "push https://github.com/acme/site.git refs/lifna-push/pilot/security/run-1:refs/heads/pilot/security/run-1") {
		t.Fatalf("calls %v", d.calls)
	}
	if strings.Contains(joined, "ghs_secret123") {
		t.Fatal("token reached argv")
	}
	if !strings.Contains(d.envFile, "GIT_CONFIG_VALUE_0=Authorization: Basic ") {
		t.Fatalf("env %q", d.envFile)
	}
	for _, c := range d.calls {
		if strings.Contains(c, "push ") && strings.Contains(c, "/var/www/html") {
			t.Fatalf("checkout was mounted while the credential was present: %s", c)
		}
	}
}

func TestPushRefusesBadRefsAndVolumes(t *testing.T) {
	for name, mutate := range map[string]func(map[string]any){
		"no token":           func(p map[string]any) { p["token"] = "" },
		"other site volume":  func(p map[string]any) { p["volume"] = "lifna-other-main-data" },
		"option as source":   func(p map[string]any) { p["source"] = "--upload-pack=x" },
		"dotdot destination": func(p map[string]any) { p["destination"] = "a..b" },
		"credential in URL":  func(p map[string]any) { p["url"] = "https://x:y@github.com/acme/site.git" },
	} {
		if _, err := Default(newScript())["git.push@1"](context.Background(), pushParams(mutate), &nopReporter{}); err == nil {
			t.Errorf("%s: expected refusal", name)
		}
	}
}
