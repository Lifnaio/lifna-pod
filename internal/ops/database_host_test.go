package ops

import (
	"context"
	"encoding/json"
	"net"
	"strings"
	"testing"
)

func withHostAddrs(t *testing.T, ips ...string) {
	t.Helper()
	old := HostAddrs
	HostAddrs = func() ([]net.Addr, error) {
		var out []net.Addr
		for _, ip := range ips {
			out = append(out, &net.IPNet{IP: net.ParseIP(ip), Mask: net.CIDRMask(24, 32)})
		}
		return out, nil
	}
	t.Cleanup(func() { HostAddrs = old })
}

func databaseHostParams(mutate func(map[string]any)) json.RawMessage {
	p := map[string]any{
		"bind_ip":       "10.0.0.3",
		"image":         "mariadb:11",
		"root_password": "rootrootrootroot1234",
		"database":      "acme_main",
		"user":          "acme_main",
		"password":      "envpassenvpass5678",
		"client_ip":     "10.0.0.2",
		"wait_seconds":  1,
	}
	if mutate != nil {
		mutate(p)
	}
	b, _ := json.Marshal(p)
	return b
}

func TestDatabaseHostPublishesOnlyOnThePrivateAddressAndLimitsTheUserToTheWebPod(t *testing.T) {
	PollInterval = 0
	withHostAddrs(t, "203.0.113.5", "10.0.0.3")
	d := newScript()
	res, err := Default(d)["database.host@1"](context.Background(), databaseHostParams(nil), &nopReporter{})
	if err != nil {
		t.Fatal(err)
	}
	if res["host"] != "10.0.0.3" {
		t.Fatalf("result %v", res)
	}
	if !d.called("run -d --name lifna-dbhost --restart unless-stopped -p 10.0.0.3:3306:3306") {
		t.Fatalf("calls %v", d.calls)
	}
	for _, c := range d.calls {
		if strings.Contains(c, "rootrootrootroot1234") || strings.Contains(c, "envpassenvpass5678") {
			t.Fatalf("secret in docker args: %s", c)
		}
	}
	if !strings.Contains(d.stdin, "'acme_main'@'10.0.0.2'") || strings.Contains(d.stdin, "@'%'") {
		t.Fatalf("sql %q", d.stdin)
	}
}

func TestDatabaseHostRefusesPublicOrForeignAddresses(t *testing.T) {
	withHostAddrs(t, "203.0.113.5", "10.0.0.3")
	cases := map[string]func(map[string]any){
		"public bind":          func(p map[string]any) { p["bind_ip"] = "203.0.113.5" },
		"address not on host":  func(p map[string]any) { p["bind_ip"] = "10.0.0.9" },
		"any address":          func(p map[string]any) { p["bind_ip"] = "0.0.0.0" },
		"wildcard client":      func(p map[string]any) { p["client_ip"] = "%" },
		"public client":        func(p map[string]any) { p["client_ip"] = "198.51.100.1" },
		"quote in password":    func(p map[string]any) { p["password"] = "abcdefghijklmnop'; DROP" },
		"backtick in database": func(p map[string]any) { p["database"] = "x`; DROP DATABASE y; --" },
	}
	for name, mutate := range cases {
		d := newScript()
		if _, err := Default(d)["database.host@1"](context.Background(), databaseHostParams(mutate), &nopReporter{}); err == nil {
			t.Errorf("%s: expected refusal", name)
		}
		if d.called("run") || d.called("volume") {
			t.Errorf("%s: touched docker before validating", name)
		}
	}
}

func TestDatabaseHostWillNotMoveOrTakeOverAContainer(t *testing.T) {
	withHostAddrs(t, "10.0.0.3")
	d := newScript()
	d.labels["lifna-dbhost"] = `{"lifna.role":"dbhost","lifna.bind":"10.0.0.4"}`
	if _, err := Default(d)["database.host@1"](context.Background(), databaseHostParams(nil), &nopReporter{}); err == nil || d.called("run") {
		t.Fatalf("moved the host: %v", d.calls)
	}
	d = newScript()
	d.labels["lifna-dbhost"] = `{"lifna.site":"intruder"}`
	if _, err := Default(d)["database.host@1"](context.Background(), databaseHostParams(nil), &nopReporter{}); err == nil || d.called("run") {
		t.Fatalf("took over: %v", d.calls)
	}
}

func TestDatabaseRemoveDropsOnlyTheNamedDatabaseAndUser(t *testing.T) {
	d := newScript()
	d.labels["lifna-dbhost"] = `{"lifna.role":"dbhost","lifna.bind":"10.0.0.3"}`
	params := json.RawMessage(`{"database":"acme_main","user":"acme_main","client_ip":"10.0.0.2"}`)
	res, err := Default(d)["database.remove@1"](context.Background(), params, &nopReporter{})
	if err != nil || res["removed"] != true {
		t.Fatalf("%v %v", res, err)
	}
	if !strings.Contains(d.stdin, "DROP DATABASE IF EXISTS `acme_main`") || !strings.Contains(d.stdin, "DROP USER IF EXISTS 'acme_main'@'10.0.0.2'") {
		t.Fatalf("sql %q", d.stdin)
	}
	if _, err := Default(d)["database.remove@1"](context.Background(), json.RawMessage(`{"database":"x`+"`"+`","user":"u","client_ip":"10.0.0.2"}`), &nopReporter{}); err == nil {
		t.Fatal("expected refusal")
	}
}
