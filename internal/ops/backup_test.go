package ops

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/lifnaio/lifna-pod/internal/sealed"
)

// streamDocker adds streaming to scriptDocker: archive commands print fixed gzip payloads and
// restore commands record what they were fed.
type streamDocker struct {
	*scriptDocker
	driver    string
	probe     *ExecResult
	probeArgs []string
	payload   map[string][]byte
	restored  map[string][]byte
}

func newStreamDocker() *streamDocker {
	s := newScript()
	s.labels["lifna-acme-main"] = `{"lifna.site":"acme"}`
	return &streamDocker{
		scriptDocker: s,
		driver:       "mysql",
		payload:      map[string][]byte{"db": gz([]byte("-- MariaDB dump\nCREATE TABLE users (uid int);")), "files": tgz("files/logo.png", "png"), "code": tgz("./composer.json", "{}")},
		restored:     map[string][]byte{},
	}
}

func (s *streamDocker) Exec(ctx context.Context, stdin []byte, args ...string) (ExecResult, error) {
	if strings.Contains(strings.Join(args, " "), "->driver()") {
		s.calls = append(s.calls, strings.Join(args[:4], " ")+" driver-probe")
		s.probeArgs = args
		if s.probe != nil {
			return *s.probe, nil
		}
		if s.driver == "" {
			return ExecResult{}, nil
		}
		return ExecResult{Stdout: []byte("\n" + driverMarker + s.driver + "\n")}, nil
	}
	return s.scriptDocker.Exec(ctx, stdin, args...)
}

func (s *streamDocker) Stream(_ context.Context, stdin io.Reader, stdout io.Writer, args ...string) (int, string, error) {
	joined := strings.Join(args, " ")
	s.calls = append(s.calls, joined)
	kind := "files"
	if strings.Contains(joined, "drush sql:") {
		kind = "db"
	} else if strings.Contains(joined, "--exclude=./vendor") {
		kind = "code"
	}
	if stdin != nil {
		b, _ := io.ReadAll(stdin)
		s.restored[kind] = b
		return 0, "", nil
	}
	_, err := stdout.Write(s.payload[kind])
	return 0, "", err
}

func gz(b []byte) []byte {
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	_, _ = w.Write(b)
	_ = w.Close()
	return buf.Bytes()
}

func tgz(name, body string) []byte {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	_ = tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body))})
	_, _ = tw.Write([]byte(body))
	_ = tw.Close()
	return gz(buf.Bytes())
}

// bucket is a tiny object store standing in for presigned S3 URLs.
type bucket struct {
	mu      sync.Mutex
	objects map[string][]byte
	headers map[string]string
}

func newBucket(t *testing.T) (*bucket, *httptest.Server) {
	b := &bucket{objects: map[string][]byte{}, headers: map[string]string{}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b.mu.Lock()
		defer b.mu.Unlock()
		switch r.Method {
		case http.MethodPut:
			if r.URL.Query().Get("X-Amz-Signature") != "sig" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			body, _ := io.ReadAll(r.Body)
			b.objects[r.URL.Path] = body
			b.headers[r.URL.Path] = r.Header.Get("Content-Type")
		case http.MethodGet:
			body, ok := b.objects[r.URL.Path]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_, _ = w.Write(body)
		}
	}))
	t.Cleanup(srv.Close)
	return b, srv
}

func backupKey(t *testing.T) []byte {
	k := make([]byte, sealed.KeySize)
	_, _ = rand.Read(k)
	return k
}

func backupParamsJSON(srv *httptest.Server, key []byte, mutate func(map[string]any)) json.RawMessage {
	p := map[string]any{
		"site":      "acme",
		"container": "lifna-acme-main",
		"key":       base64.StdEncoding.EncodeToString(key),
		"key_id":    41,
		"uploads": map[string]any{
			"db":    map[string]any{"url": srv.URL + "/b/41/db.enc?X-Amz-Signature=sig", "headers": map[string]string{"Content-Type": "application/octet-stream"}},
			"files": map[string]any{"url": srv.URL + "/b/41/files.enc?X-Amz-Signature=sig", "headers": []string{}},
		},
	}
	if mutate != nil {
		mutate(p)
	}
	raw, _ := json.Marshal(p)
	return raw
}

func TestBackupUploadsEncryptedArchivesOnly(t *testing.T) {
	PollInterval = 0
	d := newStreamDocker()
	store, srv := newBucket(t)
	key := backupKey(t)

	res, err := environmentBackup(d, srv.Client())(context.Background(), backupParamsJSON(srv, key, nil), &nopReporter{})
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"db", "files"} {
		obj := store.objects["/b/41/"+kind+".enc"]
		if !bytes.HasPrefix(obj, []byte(sealed.Magic)) || bytes.Contains(obj, []byte("CREATE TABLE")) {
			t.Fatalf("%s object is not sealed", kind)
		}
		var plain bytes.Buffer
		if err := sealed.Decrypt(&plain, bytes.NewReader(obj), key, 41); err != nil || !bytes.Equal(plain.Bytes(), d.payload[kind]) {
			t.Fatalf("%s does not decrypt to the archive: %v", kind, err)
		}
		sum := sha256.Sum256(obj)
		meta := res[kind].(map[string]any)
		if meta["sha256"] != hex.EncodeToString(sum[:]) || meta["bytes"] != int64(len(obj)) {
			t.Fatalf("%s result %v", kind, meta)
		}
	}
	if store.headers["/b/41/db.enc"] != "application/octet-stream" {
		t.Fatal("signed headers not sent")
	}
	if !d.called("exec -u www-data lifna-acme-main sh -c") {
		t.Fatalf("calls %v result %v", d.calls, res)
	}
}

func TestCopyTakesOnlyWhatWasAskedFor(t *testing.T) {
	PollInterval = 0
	d := newStreamDocker()
	d.driver = "" // a site that never finished the installer still has code
	store, srv := newBucket(t)
	key := backupKey(t)
	params := backupParamsJSON(srv, key, func(p map[string]any) {
		p["uploads"] = map[string]any{"code": map[string]any{"url": srv.URL + "/b/41/code.enc?X-Amz-Signature=sig"}}
	})

	res, err := environmentCopy(d, srv.Client())(context.Background(), params, &nopReporter{})
	if err != nil {
		t.Fatal(err)
	}
	var plain bytes.Buffer
	if err := sealed.Decrypt(&plain, bytes.NewReader(store.objects["/b/41/code.enc"]), key, 41); err != nil || !bytes.Equal(plain.Bytes(), d.payload["code"]) {
		t.Fatalf("code does not decrypt to the archive: %v", err)
	}
	if len(store.objects) != 1 || len(res) != 1 || d.called("drush sql:dump") {
		t.Fatalf("took more than the code: %v %v", res, d.calls)
	}
}

func TestCopyRefusesUnknownPartsAndBackupsStayWhole(t *testing.T) {
	_, srv := newBucket(t)
	link := map[string]any{"url": srv.URL + "/x"}
	for name, uploads := range map[string]map[string]any{"nothing": {}, "private files": {"private": link}} {
		params := backupParamsJSON(srv, backupKey(t), func(p map[string]any) { p["uploads"] = uploads })
		if _, err := environmentCopy(newStreamDocker(), srv.Client())(context.Background(), params, &nopReporter{}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	params := backupParamsJSON(srv, backupKey(t), func(p map[string]any) { p["uploads"].(map[string]any)["code"] = link })
	if _, err := environmentBackup(newStreamDocker(), srv.Client())(context.Background(), params, &nopReporter{}); err == nil {
		t.Error("a restore point took code")
	}
}

// The real script, so a change to the list can't start shipping secrets.
func TestCodeArchiveLeavesOutSecretsAndDependencies(t *testing.T) {
	dir := t.TempDir()
	keep := []string{"composer.json", "composer.lock", "config/sync/core.extension.yml", "web/modules/custom/shop/shop.module", "web/themes/custom/shop/files/icon.svg"}
	drop := []string{
		"vendor/autoload.php", ".git/config", "db/drupal.sqlite", "web/sites/default/files/a.png", "web/sites/default/settings.php",
		"web/sites/default/settings.local.php", "web/sites/default/lifna.settings.php", ".env", ".env.local", "auth.json", "private/report.pdf",
		"certs/site.key", ".lifna-runner-12/settings.php",
	}
	for _, name := range append(append([]string{}, keep...), drop...) {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	out, err := exec.Command("sh", "-c", codeArchive, "sh", dir).Output()
	if err != nil {
		t.Fatal(err)
	}
	zr, err := gzip.NewReader(bytes.NewReader(out))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for tr := tar.NewReader(zr); ; {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if h.Typeflag == tar.TypeReg {
			got[strings.TrimPrefix(h.Name, "./")] = true
		}
	}
	for _, name := range keep {
		if !got[name] {
			t.Errorf("%s is missing", name)
		}
		delete(got, name)
	}
	if len(got) != 0 {
		t.Errorf("archive also holds %v", got)
	}
}

func TestBackupRefusesUnsafeParams(t *testing.T) {
	d := newStreamDocker()
	_, srv := newBucket(t)
	cases := map[string]func(map[string]any){
		"other site container": func(p map[string]any) { p["container"] = "lifna-other-main" },
		"short key":            func(p map[string]any) { p["key"] = base64.StdEncoding.EncodeToString([]byte("short")) },
		"no key id":            func(p map[string]any) { p["key_id"] = 0 },
		"plain http": func(p map[string]any) {
			p["uploads"].(map[string]any)["db"] = map[string]any{"url": "http://storage.example.com/x"}
		},
		"missing files": func(p map[string]any) { delete(p["uploads"].(map[string]any), "files") },
		"host header": func(p map[string]any) {
			p["uploads"].(map[string]any)["db"] = map[string]any{"url": srv.URL + "/x", "headers": map[string]string{"Host": "evil"}}
		},
	}
	for name, mutate := range cases {
		if _, err := environmentBackup(d, srv.Client())(context.Background(), backupParamsJSON(srv, backupKey(t), mutate), &nopReporter{}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if len(d.restored) != 0 {
		t.Fatal("touched a container")
	}
}

func TestBackupRefusesAContainerOfAnotherSite(t *testing.T) {
	d := newStreamDocker()
	d.labels["lifna-acme-main"] = `{"lifna.site":"other"}`
	_, srv := newBucket(t)
	if _, err := environmentBackup(d, srv.Client())(context.Background(), backupParamsJSON(srv, backupKey(t), nil), &nopReporter{}); err == nil {
		t.Fatal("backed up another site's container")
	}
}

func TestBackupFailsWhenStorageRefusesAndKeepsTheURLOutOfTheError(t *testing.T) {
	PollInterval = 0
	d := newStreamDocker()
	_, srv := newBucket(t)
	params := backupParamsJSON(srv, backupKey(t), func(p map[string]any) {
		p["uploads"].(map[string]any)["db"] = map[string]any{"url": srv.URL + "/b/41/db.enc?X-Amz-Signature=wrong"}
	})
	_, err := environmentBackup(d, srv.Client())(context.Background(), params, &nopReporter{})
	if err == nil || !strings.Contains(err.Error(), "403") || strings.Contains(err.Error(), "Signature") {
		t.Fatalf("err %v", err)
	}
}

func restoreParams(srv *httptest.Server, store *bucket, key []byte, mutate func(map[string]any)) json.RawMessage {
	downloads := map[string]any{}
	for _, kind := range []string{"db", "files"} {
		sum := sha256.Sum256(store.objects["/b/41/"+kind+".enc"])
		downloads[kind] = map[string]any{"url": srv.URL + "/b/41/" + kind + ".enc?X-Amz-Signature=get", "sha256": hex.EncodeToString(sum[:])}
	}
	p := map[string]any{"site": "acme", "container": "lifna-acme-main", "key": base64.StdEncoding.EncodeToString(key), "key_id": 41, "downloads": downloads}
	if mutate != nil {
		mutate(p)
	}
	raw, _ := json.Marshal(p)
	return raw
}

func TestRestorePutsBackTheBackedUpArchives(t *testing.T) {
	PollInterval = 0
	d := newStreamDocker()
	store, srv := newBucket(t)
	key := backupKey(t)
	if _, err := environmentBackup(d, srv.Client())(context.Background(), backupParamsJSON(srv, key, nil), &nopReporter{}); err != nil {
		t.Fatal(err)
	}

	res, err := environmentRestore(d, srv.Client())(context.Background(), restoreParams(srv, store, key, nil), &nopReporter{})
	if err != nil {
		t.Fatal(err)
	}
	if res["restored"] != true || !bytes.Equal(d.restored["db"], d.payload["db"]) || !bytes.Equal(d.restored["files"], d.payload["files"]) {
		t.Fatalf("restore fed %v", d.restored)
	}
	if !d.called("exec -i -u www-data -w /var/www/html -e HOME=/tmp lifna-acme-main sh -c") || !d.called("exec -i -u www-data lifna-acme-main sh -c") {
		t.Fatalf("calls %v", d.calls)
	}
}

func TestRestoreChecksEverythingBeforeTouchingTheSite(t *testing.T) {
	PollInterval = 0
	d := newStreamDocker()
	store, srv := newBucket(t)
	key := backupKey(t)
	if _, err := environmentBackup(d, srv.Client())(context.Background(), backupParamsJSON(srv, key, nil), &nopReporter{}); err != nil {
		t.Fatal(err)
	}

	params := restoreParams(srv, store, key, nil)
	store.objects["/b/41/files.enc"][60] ^= 1
	if _, err := environmentRestore(d, srv.Client())(context.Background(), params, &nopReporter{}); err == nil || !strings.Contains(err.Error(), "checksum") {
		t.Fatalf("tampered download: %v", err)
	}
	if _, err := environmentRestore(d, srv.Client())(context.Background(), restoreParams(srv, store, key, func(p map[string]any) { p["key_id"] = 42 }), &nopReporter{}); err == nil || !strings.Contains(err.Error(), "another backup") {
		t.Fatal("restored with the wrong key id")
	}
	if len(d.restored) != 0 {
		t.Fatalf("site was touched: %v", d.restored)
	}
}

func TestDefaultAdvertisesBackupsOnlyWhenDockerCanStream(t *testing.T) {
	if _, ok := Default(newScript())["environment.backup@1"]; ok {
		t.Fatal("advertised backups without streaming")
	}
	caps := Default(CLI{}).Capabilities()
	if !strings.Contains(strings.Join(caps, ","), "environment.backup@1,environment.backup@2,environment.drush@1,environment.ensure@1,environment.exec@1,environment.export@1,environment.health@1,environment.import@1,environment.limits@1,environment.restore@1") {
		t.Fatalf("caps %v", caps)
	}
}

func TestBackupAndRestoreGoThroughDrush(t *testing.T) {
	PollInterval = 0
	d := newStreamDocker()
	store, srv := newBucket(t)
	key := backupKey(t)

	if _, err := environmentBackup(d, srv.Client())(context.Background(), backupParamsJSON(srv, key, nil), &nopReporter{}); err != nil {
		t.Fatal(err)
	}
	if !d.called("exec -u www-data -w /var/www/html -e HOME=/tmp lifna-acme-main sh -c set -e") {
		t.Fatalf("calls %v", d.calls)
	}

	if _, err := environmentRestore(d, srv.Client())(context.Background(), restoreParams(srv, store, key, nil), &nopReporter{}); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(d.restored["db"], d.payload["db"]) || !d.called("exec -i -u www-data -w /var/www/html -e HOME=/tmp lifna-acme-main") {
		t.Fatalf("restore fed %v calls %v", d.restored, d.calls)
	}
}

func TestBackupOfASiteWithoutADatabaseSaysToFinishTheInstaller(t *testing.T) {
	PollInterval = 0
	d := newStreamDocker()
	d.probe = &ExecResult{ExitCode: 1, Stderr: []byte("In Database.php line 498:\n  The specified database connection is not defined: default\n")}
	_, srv := newBucket(t)
	_, err := environmentBackup(d, srv.Client())(context.Background(), backupParamsJSON(srv, backupKey(t), nil), &nopReporter{})
	if err == nil || !strings.Contains(err.Error(), "finish the Drupal installer") {
		t.Fatalf("got %v", err)
	}
}

func TestASilentProbeIsNotReportedAsAMissingDatabase(t *testing.T) {
	for name, res := range map[string]ExecResult{
		"no output":    {},
		"only notices": {Stdout: []byte(deprecation + "\n")},
	} {
		d := newStreamDocker()
		d.probe = &res
		err := runBackup(t, d)
		if err == nil || strings.Contains(err.Error(), "installer") || !strings.Contains(err.Error(), "finished without reporting the database driver: exit 0") {
			t.Fatalf("%s: got %v", name, err)
		}
		if strings.Contains(strings.Join(d.calls, "\n"), "sql:dump") {
			t.Fatalf("%s: dumped after a failed probe", name)
		}
	}
}

const deprecation = "Deprecated: Creation of dynamic property Foo::$bar is deprecated in /var/www/html/web/modules/contrib/foo/foo.module on line 12"

func runBackup(t *testing.T, d *streamDocker) error {
	t.Helper()
	PollInterval = 0
	_, srv := newBucket(t)
	_, err := environmentBackup(d, srv.Client())(context.Background(), backupParamsJSON(srv, backupKey(t), nil), &nopReporter{})
	return err
}

func TestDriverProbeRunsDrushAsWwwDataFromTheProjectRoot(t *testing.T) {
	d := newStreamDocker()
	if err := runBackup(t, d); err != nil {
		t.Fatal(err)
	}
	want := []string{"exec", "-u", "www-data", "-w", "/var/www/html", "-e", "HOME=/tmp", "lifna-acme-main", "sh", "-c", driverProbe}
	if strings.Join(d.probeArgs, "\x00") != strings.Join(want, "\x00") {
		t.Fatalf("probe args %q", d.probeArgs)
	}
	if strings.Contains(driverProbe, "2>/dev/null") || strings.Contains(driverProbe, "|| true") {
		t.Fatal("the probe must not hide drush failures")
	}
}

func TestBackupIgnoresNoticesAroundTheDriverLine(t *testing.T) {
	d := newStreamDocker()
	d.probe = &ExecResult{Stdout: []byte("\n" + deprecation + "\n\n" + driverMarker + "mysql\n" + deprecation + "\n")}
	if err := runBackup(t, d); err != nil {
		t.Fatal(err)
	}
}

func TestDriverMarkerMustBeItsOwnLine(t *testing.T) {
	for name, stdout := range map[string]string{
		"inside a notice":  "Notice: saw " + driverMarker + "mysql in the output\n",
		"trailing garbage": driverMarker + "mysql and more\n",
		"no value":         driverMarker + "\n",
	} {
		if driver, ok := probedDriver(stdout); driver == "mysql" {
			t.Errorf("%s: accepted %q (%v)", name, driver, ok)
		}
	}
	if driver, ok := probedDriver("  " + driverMarker + "mysql\r\n"); !ok || driver != "mysql" {
		t.Fatalf("got %q %v", driver, ok)
	}
}

func TestAFailedDrushNeverPassesEvenWithAMySQLMarker(t *testing.T) {
	d := newStreamDocker()
	d.probe = &ExecResult{ExitCode: 1, Stdout: []byte(driverMarker + "mysql\n"), Stderr: []byte("PHP Fatal error: Allowed memory size exhausted\n")}
	err := runBackup(t, d)
	if err == nil || !strings.Contains(err.Error(), "exit 1") || !strings.Contains(err.Error(), "Allowed memory size") {
		t.Fatalf("got %v", err)
	}
	if len(d.calls) > 0 && strings.Contains(strings.Join(d.calls, "\n"), "sql:dump") {
		t.Fatal("dumped after a failed probe")
	}
}

func TestFailedProbeExplainsFromStderrBeforeNoisyStdout(t *testing.T) {
	d := newStreamDocker()
	d.probe = &ExecResult{
		ExitCode: 1,
		Stdout:   []byte(deprecation + "\n" + deprecation + "\n"),
		Stderr:   []byte("In Connection.php line 82:\n  SQLSTATE[HY000] [2002] Connection refused\n"),
	}
	err := runBackup(t, d)
	if err == nil || !strings.Contains(err.Error(), "Connection refused") || strings.Contains(err.Error(), "Deprecated") || strings.Contains(err.Error(), "installer") {
		t.Fatalf("got %v", err)
	}
}

func TestFailedProbeFallsBackToStdout(t *testing.T) {
	d := newStreamDocker()
	d.probe = &ExecResult{ExitCode: 255, Stdout: []byte("Drush command terminated abnormally.\n")}
	if err := runBackup(t, d); err == nil || !strings.Contains(err.Error(), "exit 255: Drush command terminated abnormally.") {
		t.Fatalf("got %v", err)
	}
}

func TestProbeDiagnosticsAreBoundedAndMaskCredentials(t *testing.T) {
	stderr := strings.Repeat("noise line\n", 50) +
		"PDOException: connect to mysql://drupal:hunter2@db.internal/drupal failed\n" +
		"settings: 'password' => 'hunter2', 'host' => 'db'\n" +
		"retry with --db-url=mysql://root:s3cret@127.0.0.1/x " + strings.Repeat("y", 2000) + "\n"
	got := probeDiagnostic(ExecResult{ExitCode: 1, Stderr: []byte(stderr)})
	if strings.Contains(got, "hunter2") || strings.Contains(got, "s3cret") {
		t.Fatalf("leaked a credential: %s", got)
	}
	if len(got) > maxDiagnosticBytes+32 {
		t.Fatalf("diagnostic is %d bytes", len(got))
	}
	if got := probeDiagnostic(ExecResult{ExitCode: 3}); got != "exit 3" {
		t.Fatalf("empty diagnostic %q", got)
	}
}

func TestBackupNamesADriverThatIsNotMariaDB(t *testing.T) {
	d := newStreamDocker()
	d.driver = "sqlite"
	if err := runBackup(t, d); err == nil || !strings.Contains(err.Error(), "sqlite") {
		t.Fatalf("got %v", err)
	}
}

func TestDumpKeepsDrushOutputOutOfTheArchive(t *testing.T) {
	if !strings.Contains(mysqlDump, `--result-file="$tmp" >&2`) || strings.Contains(mysqlDump, `sql:dump > "$tmp"`) {
		t.Fatalf("drush's stdout can reach the SQL or the archive stream:\n%s", mysqlDump)
	}
}

func TestRestoreSucceedsWithNoisyDrushOutput(t *testing.T) {
	PollInterval = 0
	d := newStreamDocker()
	store, srv := newBucket(t)
	key := backupKey(t)
	if _, err := environmentBackup(d, srv.Client())(context.Background(), backupParamsJSON(srv, key, nil), &nopReporter{}); err != nil {
		t.Fatal(err)
	}
	d.probe = &ExecResult{Stdout: []byte(deprecation + "\n" + driverMarker + "mysql\n" + deprecation + "\n")}
	if _, err := environmentRestore(d, srv.Client())(context.Background(), restoreParams(srv, store, key, nil), &nopReporter{}); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(d.restored["db"], d.payload["db"]) || !bytes.Equal(d.restored["files"], d.payload["files"]) {
		t.Fatalf("restore fed %v", d.restored)
	}
}

func TestFailedProbeStopsRestoreBeforeAnythingDestructive(t *testing.T) {
	PollInterval = 0
	d := newStreamDocker()
	store, srv := newBucket(t)
	key := backupKey(t)
	if _, err := environmentBackup(d, srv.Client())(context.Background(), backupParamsJSON(srv, key, nil), &nopReporter{}); err != nil {
		t.Fatal(err)
	}
	d.calls = nil
	d.probe = &ExecResult{ExitCode: 1, Stdout: []byte(driverMarker + "mysql\n"), Stderr: []byte("SQLSTATE[HY000] [2002] Connection refused\n")}
	if _, err := environmentRestore(d, srv.Client())(context.Background(), restoreParams(srv, store, key, nil), &nopReporter{}); err == nil {
		t.Fatal("restored after a failed probe")
	}
	if len(d.restored) != 0 || strings.Contains(strings.Join(d.calls, "\n"), "sql:drop") {
		t.Fatalf("site was touched: restored %v calls %v", d.restored, d.calls)
	}
}

func scrubbedCopyParams(srv *httptest.Server, key []byte, kinds ...string) json.RawMessage {
	return backupParamsJSON(srv, key, func(p map[string]any) {
		uploads := map[string]any{}
		for _, kind := range kinds {
			uploads[kind] = map[string]any{"url": srv.URL + "/b/41/" + kind + ".enc?X-Amz-Signature=sig"}
		}
		p["uploads"] = uploads
		p["scrub"] = json.RawMessage(emailRule)
	})
}

func TestCopyRemovesPersonalDataBeforeSealing(t *testing.T) {
	PollInterval = 0
	d := newTransferDocker()
	d.failSQL["webform_submission"] = "ERROR 1146 (42S02) at line 1: Table 'x.webform_submission' doesn't exist"
	store, srv := newBucket(t)
	key := backupKey(t)

	res, err := environmentCopy(d, srv.Client())(context.Background(), scrubbedCopyParams(srv, key, "db", "files", "code"), &nopReporter{})
	if err != nil {
		t.Fatal(err)
	}
	var plain bytes.Buffer
	if err := sealed.Decrypt(&plain, bytes.NewReader(store.objects["/b/41/db.enc"]), key, 41); err != nil {
		t.Fatal(err)
	}
	if got := gunzip(t, plain.Bytes()); got != "-- scrubbed dump\n" {
		t.Fatalf("sealed %q, not the scrubbed copy", got)
	}
	scrub := res["scrub"].(map[string]any)
	if fmt.Sprint(scrub["applied"], scrub["skipped"]) != "[emails] [webform]" || len(store.objects) != 3 {
		t.Fatalf("result %v", res)
	}
	if len(d.restored) != 0 || !strings.HasPrefix(d.rootSQL[len(d.rootSQL)-1], "DROP DATABASE") {
		t.Fatal("the site was written to or the copy was left behind")
	}
}

func TestCopyUploadsNothingWhenPersonalDataStays(t *testing.T) {
	PollInterval = 0
	d := newTransferDocker()
	d.failSQL["SET mail"] = "ERROR 1054 (42S22) at line 1: Unknown column"
	store, srv := newBucket(t)
	_, err := environmentCopy(d, srv.Client())(context.Background(), scrubbedCopyParams(srv, backupKey(t), "db", "files", "code"), &nopReporter{})
	if err == nil || !strings.Contains(err.Error(), "nothing was copied") || len(store.objects) != 0 {
		t.Fatalf("%v, uploaded %d", err, len(store.objects))
	}
	if _, err := environmentBackup(d, srv.Client())(context.Background(), scrubbedCopyParams(srv, backupKey(t), "db", "files"), &nopReporter{}); err == nil || !strings.Contains(err.Error(), "params.scrub") {
		t.Fatalf("a restore point was scrubbed: %v", err)
	}
}
