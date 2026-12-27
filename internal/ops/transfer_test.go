package ops

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// transferDocker plays the site's MariaDB too: it answers the scratch database's client calls.
type transferDocker struct {
	*streamDocker
	tables  string            // SHOW TABLES
	failSQL map[string]string // statement fragment to client stderr
	rootSQL []string
	scratch []string
}

func newTransferDocker() *transferDocker {
	s := newStreamDocker()
	s.labels["lifna-acme-db"] = `{"lifna.site":"acme","lifna.role":"mariadb"}`
	return &transferDocker{streamDocker: s, tables: "node\nusers_field_data\ncache_entity\n", failSQL: map[string]string{}}
}

func (s *transferDocker) Exec(ctx context.Context, stdin []byte, args ...string) (ExecResult, error) {
	if strings.Contains(strings.Join(args, " "), "mariadb -N -B -h 127.0.0.1 -uroot") {
		s.rootSQL = append(s.rootSQL, string(stdin))
		return ExecResult{}, nil
	}
	return s.streamDocker.Exec(ctx, stdin, args...)
}

func (s *transferDocker) Stream(ctx context.Context, stdin io.Reader, stdout io.Writer, args ...string) (int, string, error) {
	joined := strings.Join(args, " ")
	if !strings.Contains(joined, "LIFNA_SCRATCH") {
		return s.streamDocker.Stream(ctx, stdin, stdout, args...)
	}
	if !strings.Contains(joined, "-u nobody") || strings.Contains(joined, "MARIADB_ROOT_PASSWORD") {
		return 1, "scratch work must not run with the root password", nil
	}
	if stdin == nil {
		_, _ = io.WriteString(stdout, "-- scrubbed dump\n")
		return 0, "", nil
	}
	b, _ := io.ReadAll(stdin)
	sql := string(b)
	s.scratch = append(s.scratch, sql)
	for fragment, stderr := range s.failSQL {
		if strings.Contains(sql, fragment) {
			return 1, stderr, nil
		}
	}
	switch {
	case strings.Contains(sql, "SHOW TABLES"):
		_, _ = io.WriteString(stdout, s.tables)
	case strings.Contains(sql, "information_schema.tables"):
		_, _ = io.WriteString(stdout, "cache_entity\nsessions\n")
	}
	return 0, "", nil
}

func exportParams(srv *httptest.Server, scrub string, kinds ...string) json.RawMessage {
	uploads := map[string]any{}
	for _, kind := range kinds {
		uploads[kind] = map[string]any{"url": srv.URL + "/t/" + kind + ".gz?X-Amz-Signature=sig"}
	}
	b, _ := json.Marshal(uploads)
	return json.RawMessage(fmt.Sprintf(`{"site":"acme","container":"lifna-acme-main","scrub":%s,"uploads":%s}`, scrub, b))
}

func importParams(srv *httptest.Server, store *bucket, archives map[string][]byte) json.RawMessage {
	downloads := map[string]any{}
	for kind, body := range archives {
		store.objects["/t/"+kind] = body
		sum := sha256.Sum256(body)
		downloads[kind] = map[string]any{"url": srv.URL + "/t/" + kind, "sha256": hex.EncodeToString(sum[:]), "bytes": len(body)}
	}
	b, _ := json.Marshal(map[string]any{"site": "acme", "container": "lifna-acme-main", "downloads": downloads})
	return b
}

func gunzip(t *testing.T, b []byte) string {
	t.Helper()
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	out, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

const emailRule = `{"rules":[{"name":"emails","sql":"UPDATE users_field_data SET mail = ''"},{"name":"webform","sql":"DELETE FROM webform_submission"}]}`

func TestExportScrubsACopyAndNeverTheSite(t *testing.T) {
	store, srv := newBucket(t)
	d := newTransferDocker()
	d.failSQL["webform_submission"] = "ERROR 1146 (42S02) at line 1: Table 'x.webform_submission' doesn't exist"

	res, err := environmentExport(d, srv.Client())(context.Background(), exportParams(srv, emailRule, "db", "files"), &nopReporter{})
	if err != nil {
		t.Fatal(err)
	}
	if got := gunzip(t, store.objects["/t/db.gz"]); got != "-- scrubbed dump\n" {
		t.Fatalf("uploaded %q, not the scrubbed copy", got)
	}
	scrub := res["scrub"].(map[string]any)
	if fmt.Sprint(scrub["applied"], scrub["skipped"]) != "[emails] [webform]" {
		t.Fatalf("scrub report %v", scrub)
	}
	sum := sha256.Sum256(store.objects["/t/db.gz"])
	if res["db"].(map[string]any)["sha256"] != hex.EncodeToString(sum[:]) || res["files"] == nil {
		t.Fatalf("result %v", res)
	}
	if len(d.restored) != 0 {
		t.Fatalf("the site was written to: %v", d.restored)
	}
	all := strings.Join(d.scratch, "")
	if !strings.Contains(all, "TRUNCATE TABLE `cache_entity`") || !strings.Contains(all, "TRUNCATE TABLE `sessions`") {
		t.Fatalf("caches and sessions kept: %s", all)
	}
	last := d.rootSQL[len(d.rootSQL)-1]
	if !strings.HasPrefix(last, "DROP DATABASE IF EXISTS `lifna_scratch_") || !strings.Contains(last, "DROP USER") {
		t.Fatalf("the copy was left behind: %s", last)
	}
}

func TestExportUploadsNothingWhenScrubbingFails(t *testing.T) {
	for name, setup := range map[string]func(*transferDocker){
		"rule fails":        func(d *transferDocker) { d.failSQL["SET mail"] = "ERROR 1054 (42S22) at line 1: Unknown column" },
		"tables are hidden": func(d *transferDocker) { d.tables = "drupal_users_field_data\n" },
	} {
		store, srv := newBucket(t)
		d := newTransferDocker()
		setup(d)
		_, err := environmentExport(d, srv.Client())(context.Background(), exportParams(srv, emailRule, "db"), &nopReporter{})
		if err == nil || !strings.Contains(err.Error(), "nothing was copied") {
			t.Fatalf("%s: %v", name, err)
		}
		if len(store.objects) != 0 {
			t.Fatalf("%s: uploaded %v", name, store.objects)
		}
		if !strings.HasPrefix(d.rootSQL[len(d.rootSQL)-1], "DROP DATABASE") {
			t.Fatalf("%s: the copy was left behind", name)
		}
	}
}

func TestExportWithoutScrubKeepsTheDump(t *testing.T) {
	store, srv := newBucket(t)
	d := newTransferDocker()
	if _, err := environmentExport(d, srv.Client())(context.Background(), exportParams(srv, "null", "db"), &nopReporter{}); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(store.objects["/t/db.gz"], d.payload["db"]) || len(d.rootSQL) != 0 {
		t.Fatal("the dump was changed")
	}
}

func TestImportTriesTheDatabaseOutFirst(t *testing.T) {
	store, srv := newBucket(t)
	d := newTransferDocker()
	dump := gz([]byte("CREATE TABLE users_field_data (uid int);\n/*!50003 CREATE*/ /*!50017 DEFINER=`db`@`%`*/ /*!50003 TRIGGER t*/;\nINSERT INTO node VALUES ('DEFINER=`kept`@`%`');\n"))
	res, err := environmentImport(d, srv.Client())(context.Background(), importParams(srv, store, map[string][]byte{"db": dump}), &nopReporter{})
	if err != nil || res["changed"] != true {
		t.Fatalf("%v %v", res, err)
	}
	got := gunzip(t, d.restored["db"])
	if !strings.HasPrefix(got, sandboxLine) || strings.Contains(got, "`db`@`%`") || !strings.Contains(got, "DEFINER=`kept`@`%`") {
		t.Fatalf("imported %s", got)
	}
	if _, touched := d.restored["files"]; touched {
		t.Fatal("files were replaced by a database-only upload")
	}
}

func TestImportLeavesTheSiteAloneWhenAnUploadIsBad(t *testing.T) {
	good := gz([]byte("CREATE TABLE users_field_data (uid int);"))
	link := func() []byte {
		var buf bytes.Buffer
		tw := tar.NewWriter(&buf)
		_ = tw.WriteHeader(&tar.Header{Name: "files/secrets", Typeflag: tar.TypeSymlink, Linkname: "/etc"})
		_ = tw.Close()
		return gz(buf.Bytes())
	}()
	cases := map[string]struct {
		archives map[string][]byte
		break_   func(*transferDocker)
		want     string
	}{
		"database won't import": {map[string][]byte{"db": good, "files": tgz("files/a", "a")}, func(d *transferDocker) {
			d.failSQL["CREATE TABLE"] = "INSERT INTO users VALUES ('sam@acme.example')\nERROR 1064 (42000) at line 1: syntax"
		}, "ERROR 1064"},
		"not Drupal":        {map[string][]byte{"db": good}, func(d *transferDocker) { d.tables = "wp_users\n" }, "users_field_data"},
		"symlink":           {map[string][]byte{"db": good, "files": link}, nil, "link"},
		"outside files":     {map[string][]byte{"files": tgz("settings.php", "x")}, nil, "outside"},
		"climbs out":        {map[string][]byte{"files": tgz("files/../../settings.php", "x")}, nil, "outside"},
		"damaged files":     {map[string][]byte{"files": tgz("files/a", "a")[:40]}, nil, "damaged"},
		"database not gzip": {map[string][]byte{"db": []byte("hello")}, nil, "gzip"},
	}
	for name, c := range cases {
		store, srv := newBucket(t)
		d := newTransferDocker()
		if c.break_ != nil {
			c.break_(d)
		}
		res, err := environmentImport(d, srv.Client())(context.Background(), importParams(srv, store, c.archives), &nopReporter{})
		if err == nil || !strings.Contains(err.Error(), c.want) || strings.Contains(err.Error(), "sam@acme.example") {
			t.Fatalf("%s: %v", name, err)
		}
		if res["changed"] != false || len(d.restored) != 0 {
			t.Fatalf("%s: the site was touched (%v)", name, res)
		}
	}
}

func TestImportRefusesAChangedDownloadAndAFullDisk(t *testing.T) {
	store, srv := newBucket(t)
	d := newTransferDocker()
	params := importParams(srv, store, map[string][]byte{"files": tgz("files/a", "a")})
	store.objects["/t/files"][20] ^= 1
	if _, err := environmentImport(d, srv.Client())(context.Background(), params, &nopReporter{}); err == nil || !strings.Contains(err.Error(), "checksum") {
		t.Fatalf("tampered upload: %v", err)
	}
	if err := checkRoom(t.TempDir(), 1<<55); err == nil || !strings.Contains(err.Error(), "disk free") {
		t.Fatalf("full disk: %v", err)
	}
}

func TestTransfersValidateTheirParams(t *testing.T) {
	_, srv := newBucket(t)
	d := newTransferDocker()
	for _, raw := range []string{
		`{"site":"acme","container":"lifna-other-main","uploads":{"db":{"url":"https://s.test/x"}}}`,
		`{"site":"acme","container":"lifna-acme-main","uploads":{}}`,
		`{"site":"acme","container":"lifna-acme-main","uploads":{"code":{"url":"https://s.test/x"}}}`,
		`{"site":"acme","container":"lifna-acme-main","uploads":{"db":{"url":"http://s.test/x"}}}`,
		`{"site":"acme","container":"lifna-acme-main","uploads":{"db":{"url":"https://s.test/x"}},"scrub":{"rules":[{"name":"x","sql":" "}]}}`,
	} {
		if _, err := environmentExport(d, srv.Client())(context.Background(), json.RawMessage(raw), &nopReporter{}); err == nil {
			t.Fatalf("accepted %s", raw)
		}
	}
	if _, err := environmentImport(d, srv.Client())(context.Background(), json.RawMessage(`{"site":"acme","container":"lifna-acme-main","downloads":{"db":{"url":"https://s.test/x"}}}`), &nopReporter{}); err == nil {
		t.Fatal("accepted a download without a checksum")
	}
	if len(d.calls) != 0 {
		t.Fatalf("ran %v", d.calls)
	}
}

func TestWithoutDefinersCopesWithLongLines(t *testing.T) {
	long := "INSERT INTO t VALUES ('" + strings.Repeat("x", 300*1024) + "/*!50 DEFINER=`a`@`b`');"
	in := long + "\n/*!50013 DEFINER=`a`@`b` SQL SECURITY DEFINER */\nlast"
	out, err := io.ReadAll(withoutDefiners(strings.NewReader(in)))
	if err != nil || string(out) != long+"\n/*!50013  SQL SECURITY DEFINER */\nlast" {
		t.Fatalf("%v: got %d bytes ending %q", err, len(out), out[len(out)-60:])
	}
}

// Drupal makes sites/default read-only, so the files folder can't be replaced, only refilled.
func TestFilesRestoreWorksInAReadOnlySiteFolder(t *testing.T) {
	root := t.TempDir()
	files := filepath.Join(root, "sites/default/files")
	for _, dir := range []string{"old", ".hidden"} {
		if err := os.MkdirAll(filepath.Join(files, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(files, "old", "stale.txt"), []byte("stale"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(filepath.Join(files, "old"), 0o555)
	_ = os.Chmod(filepath.Dir(files), 0o555)
	t.Cleanup(func() { _ = os.Chmod(filepath.Dir(files), 0o755) })

	cmd := exec.Command("sh", "-c", filesRestore, "sh", root)
	cmd.Stdin = bytes.NewReader(tgz("files/new logo.png", "png"))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	entries, _ := os.ReadDir(files)
	if len(entries) != 1 || entries[0].Name() != "new logo.png" {
		t.Fatalf("files now holds %v", entries)
	}
}
