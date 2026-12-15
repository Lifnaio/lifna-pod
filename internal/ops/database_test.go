package ops

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func databaseParams(mutate func(map[string]any)) json.RawMessage {
	p := map[string]any{
		"site":          "acme",
		"container":     "lifna-acme-db",
		"volume":        "lifna-acme-db-7-data",
		"image":         "mariadb:11",
		"root_password": "rootrootrootroot1234",
		"database":      "drupal_main",
		"user":          "drupal_main",
		"password":      "envpassenvpass5678",
		"wait_seconds":  1,
	}
	if mutate != nil {
		mutate(p)
	}
	b, _ := json.Marshal(p)
	return b
}

func TestDatabaseEnsureStartsMariadbOnTheSiteNetworkWithoutSecretsInArgs(t *testing.T) {
	PollInterval = 0
	d := newScript()
	res, err := Default(d)["database.ensure@1"](context.Background(), databaseParams(nil), &nopReporter{})
	if err != nil {
		t.Fatal(err)
	}
	if res["database"] != "drupal_main" {
		t.Fatalf("result %v", res)
	}
	if !d.called("run -d --name lifna-acme-db --restart unless-stopped --network lifna-acme-net") || !d.called("volume create --label lifna.site=acme lifna-acme-db-7-data") {
		t.Fatalf("calls %v", d.calls)
	}
	for _, c := range d.calls {
		if strings.Contains(c, "rootrootrootroot1234") || strings.Contains(c, "envpassenvpass5678") || strings.Contains(c, " -p ") {
			t.Fatalf("secret or published port in docker args: %s", c)
		}
	}
	if !strings.Contains(d.envFile, "MARIADB_ROOT_PASSWORD=rootrootrootroot1234\n") {
		t.Fatalf("env file %q", d.envFile)
	}
	if !strings.Contains(d.stdin, "CREATE DATABASE IF NOT EXISTS `drupal_main`") || !strings.Contains(d.stdin, "IDENTIFIED BY 'envpassenvpass5678'") {
		t.Fatalf("sql %q", d.stdin)
	}
}

func TestDatabaseEnsureReusesTheSitesRunningMariadb(t *testing.T) {
	PollInterval = 0
	d := newScript()
	d.labels["lifna-acme-db"] = `{"lifna.site":"acme","lifna.role":"mariadb"}`
	if _, err := Default(d)["database.ensure@1"](context.Background(), databaseParams(nil), &nopReporter{}); err != nil {
		t.Fatal(err)
	}
	if d.called("run") || !d.called("start lifna-acme-db") {
		t.Fatalf("calls %v", d.calls)
	}
}

func TestDatabaseEnsureRefusesUnsafeParams(t *testing.T) {
	cases := map[string]func(map[string]any){
		"another site's db":     func(p map[string]any) { p["container"] = "lifna-other-db" },
		"another site's volume": func(p map[string]any) { p["volume"] = "lifna-other-db-7-data" },
		"tenant volume":         func(p map[string]any) { p["volume"] = "lifna-acme-main-7-data" },
		"shared network":        func(p map[string]any) { p["network"] = "lifna-net" },
		"flag as image":         func(p map[string]any) { p["image"] = "--privileged" },
		"quote in password":     func(p map[string]any) { p["password"] = "abcdefghijklmnop'; DROP" },
		"short root password":   func(p map[string]any) { p["root_password"] = "short" },
		"backtick in database":  func(p map[string]any) { p["database"] = "x`; DROP DATABASE y; --" },
		"quote in user":         func(p map[string]any) { p["user"] = "x'@'%" },
	}
	for name, mutate := range cases {
		d := newScript()
		if _, err := Default(d)["database.ensure@1"](context.Background(), databaseParams(mutate), &nopReporter{}); err == nil {
			t.Errorf("%s: expected refusal", name)
		}
		if d.called("run") || d.called("volume") {
			t.Errorf("%s: touched docker before validating", name)
		}
	}
}

func TestDatabaseEnsureWillNotTakeOverAnotherContainer(t *testing.T) {
	d := newScript()
	d.labels["lifna-acme-db"] = `{"lifna.site":"intruder"}`
	if _, err := Default(d)["database.ensure@1"](context.Background(), databaseParams(nil), &nopReporter{}); err == nil || d.called("run") {
		t.Fatalf("took over: %v", d.calls)
	}
}
