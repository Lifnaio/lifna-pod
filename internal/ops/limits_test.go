package ops

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

type statsDocker struct {
	*scriptDocker
	usage string
}

func (s statsDocker) Run(ctx context.Context, args ...string) ([]byte, error) {
	out, err := s.scriptDocker.Run(ctx, args...)
	if args[0] == "stats" {
		return []byte(s.usage + "\n"), nil
	}
	return out, err
}

func setLimit(t *testing.T, usage, params string) (statsDocker, map[string]any, error) {
	t.Helper()
	d := statsDocker{newScript(), usage}
	d.labels["lifna-acme-main"] = `{"lifna.site":"acme"}`
	d.labels["lifna-acme-db"] = `{"lifna.site":"other"}`
	res, err := Default(d)[LimitsCapability](context.Background(), json.RawMessage(params), &nopReporter{})
	return d, res, err
}

func TestLimitsChangeTheCapInPlace(t *testing.T) {
	d, res, err := setLimit(t, "812.4MiB / 2GiB", `{"site":"acme","container":"lifna-acme-main","limits":{"memory":"6144m"}}`)
	if err != nil || res["memory"] != "6144m" {
		t.Fatalf("%v %v", res, err)
	}
	if !d.called("update --memory 6144m --memory-swap 6144m lifna-acme-main") || d.called("stop") || d.called("run") {
		t.Fatalf("calls %v", d.calls)
	}
}

func TestLimitsNeverDropBelowWhatTheSiteUses(t *testing.T) {
	params := `{"site":"acme","container":"lifna-acme-main","limits":{"memory":"2g"}}`
	for _, usage := range []string{"5.5GiB / 6GiB", "1.9GiB / 6GiB", "nonsense"} {
		d, _, err := setLimit(t, usage, params)
		if err == nil || d.called("update") {
			t.Fatalf("%s: err %v calls %v", usage, err, d.calls)
		}
	}
	d, _, err := setLimit(t, "5.5GiB / 6GiB", strings.Replace(params, `{"site"`, `{"force":true,"site"`, 1))
	if err != nil || !d.called("update --memory 2g --memory-swap 2g lifna-acme-main") {
		t.Fatalf("force: %v %v", err, d.calls)
	}
}

func TestLimitsRefuseBadRequests(t *testing.T) {
	for _, params := range []string{
		`{"site":"acme","container":"lifna-acme-main"}`,
		`{"site":"acme","container":"lifna-acme-main","limits":{"memory":"lots"}}`,
		`{"site":"acme","container":"lifna-acme-db","limits":{"memory":"2g"}}`,
		`{"site":"acme","container":"lifna-other-main","limits":{"memory":"2g"}}`,
	} {
		if d, _, err := setLimit(t, "1MiB / 2GiB", params); err == nil || d.called("update") {
			t.Fatalf("%s: err %v calls %v", params, err, d.calls)
		}
	}
	if _, res, err := setLimit(t, "", `{"site":"acme","container":"lifna-acme-gone","limits":{"memory":"2g"}}`); err != nil || res["existed"] != false {
		t.Fatalf("missing: %v %v", res, err)
	}
}
