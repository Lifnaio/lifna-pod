package ops

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

type fakeDocker map[string]string

func (f fakeDocker) Run(_ context.Context, args ...string) ([]byte, error) {
	out, ok := f[args[0]+" "+args[len(args)-1]]
	if !ok {
		return nil, errors.New("no such object")
	}
	return []byte(out), nil
}

func (f fakeDocker) Exec(_ context.Context, _ []byte, args ...string) (ExecResult, error) {
	return ExecResult{ExitCode: 1}, nil
}

type nopReporter struct{ logs []string }

func (n *nopReporter) Progress(string, int)  {}
func (n *nopReporter) Log(_, message string) { n.logs = append(n.logs, message) }

func TestReconcileListsLifnaContainers(t *testing.T) {
	d := fakeDocker{"ps {{json .}}": `{"Names":"lifna-acme-main","State":"running","Status":"Up 2 hours","Labels":"lifna.site=acme,lifna.env=main"}
{"Names":"lifna-acme-redis","State":"running","Status":"Up","Labels":"lifna.site=acme,lifna.role=redis"}`}
	res, err := Default(d)["pod.reconcile@1"](context.Background(), nil, &nopReporter{})
	if err != nil {
		t.Fatal(err)
	}
	got := res["containers"].([]containerSummary)
	if len(got) != 2 || got[0].Site != "acme" || got[1].Role != "redis" {
		t.Fatalf("%+v", got)
	}
}

func TestHealthValidatesAndInspects(t *testing.T) {
	d := fakeDocker{
		"inspect lifna-acme-main": `{"State":{"Status":"running","Running":true,"Health":{"Status":"healthy"}},"Config":{"Image":"ghcr.io/lifnaio/drupal-runner:8.4","Labels":{"lifna.site":"acme"}}}`,
		"inspect lifna-other":     `{"State":{"Status":"running","Running":true},"Config":{"Labels":{}}}`,
	}
	h := Default(d)["environment.health@1"]

	res, err := h(context.Background(), json.RawMessage(`{"container":"lifna-acme-main"}`), &nopReporter{})
	if err != nil || res["running"] != true || res["health"] != "healthy" || res["image"] != "ghcr.io/lifnaio/drupal-runner:8.4" {
		t.Fatalf("res %v err %v", res, err)
	}
	if _, err := h(context.Background(), json.RawMessage(`{"container":"postgres; rm -rf /"}`), &nopReporter{}); err == nil {
		t.Fatal("expected invalid name to be refused")
	}
	if _, err := h(context.Background(), json.RawMessage(`{"container":"lifna-other"}`), &nopReporter{}); err == nil || !strings.Contains(err.Error(), "not a Lifna container") {
		t.Fatalf("expected unlabelled container refusal, got %v", err)
	}
	res, err = h(context.Background(), json.RawMessage(`{"container":"lifna-missing"}`), &nopReporter{})
	if err != nil || res["exists"] != false {
		t.Fatalf("missing container: %v %v", res, err)
	}
}

func TestCapabilitiesAreSorted(t *testing.T) {
	caps := Default(fakeDocker{}).Capabilities()
	want := "database.ensure@1 environment.drush@1 environment.ensure@1 environment.exec@1 environment.health@1 environment.start@1 environment.stop@1 git.fetch@1 git.push@1 pod.reconcile@1 resources.remove@1"
	if strings.Join(caps, " ") != want {
		t.Fatal(caps)
	}
}
