package ops

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func fetchParams(mutate func(map[string]any)) json.RawMessage {
	p := map[string]any{
		"site":   "acme",
		"volume": "lifna-acme-main-7-git",
		"image":  "ghcr.io/lifnaio/drupal-runner:php8.3",
		"url":    "https://github.com/acme/site.git",
		"token":  "ghs_secrettoken123",
	}
	if mutate != nil {
		mutate(p)
	}
	b, _ := json.Marshal(p)
	return b
}

func TestGitFetchKeepsTheTokenOutOfArgsAndTheMirror(t *testing.T) {
	d := newScript()
	if _, err := Default(d)["git.fetch@1"](context.Background(), fetchParams(nil), &nopReporter{}); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(d.calls, "\n")
	if strings.Contains(joined, "ghs_secrettoken123") {
		t.Fatalf("token in docker args: %s", joined)
	}
	if !strings.Contains(joined, "fetch --prune https://github.com/acme/site.git +refs/heads/*:refs/heads/*") || !strings.Contains(joined, "core.hooksPath=/dev/null") {
		t.Fatalf("calls %v", d.calls)
	}
	if !strings.Contains(joined, "-v lifna-acme-main-7-git:/var/lib/lifna-git --entrypoint git") || strings.Contains(joined, ":/var/www/html") {
		t.Fatalf("fetch container should mount only the mirror: %v", d.calls)
	}
	if !strings.Contains(d.envFile, "GIT_CONFIG_KEY_0=http.https://github.com/.extraHeader\n") || !strings.Contains(d.envFile, "GIT_CONFIG_VALUE_0=Authorization: Basic ") {
		t.Fatalf("env file %q", d.envFile)
	}
}

func TestGitFetchWorksWithoutAToken(t *testing.T) {
	d := newScript()
	if _, err := Default(d)["git.fetch@1"](context.Background(), fetchParams(func(p map[string]any) { delete(p, "token") }), &nopReporter{}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(d.envFile, "GIT_CONFIG") {
		t.Fatalf("env file %q", d.envFile)
	}
}

func TestGitFetchRefusesUnsafeParams(t *testing.T) {
	cases := map[string]func(map[string]any){
		"another site's mirror": func(p map[string]any) { p["volume"] = "lifna-other-main-git" },
		"tenant volume":         func(p map[string]any) { p["volume"] = "lifna-acme-main-7-data" },
		"ssh url":               func(p map[string]any) { p["url"] = "ssh://git@github.com/acme/site.git" },
		"local path":            func(p map[string]any) { p["url"] = "/var/run/docker.sock" },
		"credentials in url":    func(p map[string]any) { p["url"] = "https://x:y@github.com/acme/site.git" },
		"option as url":         func(p map[string]any) { p["url"] = "--upload-pack=touch /tmp/x" },
		"line break in token":   func(p map[string]any) { p["token"] = "abc\nGIT_SSH_COMMAND=x" },
		"flag as image":         func(p map[string]any) { p["image"] = "--privileged" },
	}
	for name, mutate := range cases {
		d := newScript()
		if _, err := Default(d)["git.fetch@1"](context.Background(), fetchParams(mutate), &nopReporter{}); err == nil {
			t.Errorf("%s: expected refusal", name)
		}
		if len(d.calls) > 0 {
			t.Errorf("%s: touched docker before validating: %v", name, d.calls)
		}
	}
}
