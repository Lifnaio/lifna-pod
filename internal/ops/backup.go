package ops

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"github.com/lifnaio/lifna-pod/internal/sealed"
)

// Streamer runs docker with streamed stdin and stdout, so backups never sit in memory.
type Streamer interface {
	Stream(ctx context.Context, stdin io.Reader, stdout io.Writer, args ...string) (exitCode int, stderr string, err error)
}

// StreamDocker is a Docker that can also stream; backups and restores need it.
type StreamDocker interface {
	Docker
	Streamer
}

// Stream runs docker, piping stdin in and stdout out, and returns the exit code and some stderr.
func (c CLI) Stream(ctx context.Context, stdin io.Reader, stdout io.Writer, args ...string) (int, string, error) {
	bin := c.Binary
	if bin == "" {
		bin = "docker"
	}
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Stdin = stdin
	cmd.Stdout = stdout
	var stderr limitedBuffer
	cmd.Stderr = &stderr
	err := cmd.Run()
	if ee, ok := err.(*exec.ExitError); ok {
		return ee.ExitCode(), stderr.String(), nil
	}
	return 0, stderr.String(), err
}

type limitedBuffer struct{ bytes.Buffer }

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if room := 16*1024 - b.Len(); room > 0 {
		b.Buffer.Write(p[:min(len(p), room)])
	}
	return len(p), nil
}

var (
	sqlitePath  = regexp.MustCompile(`^/var/www/html(/[A-Za-z0-9._-]+)+$`)
	sha256Hex   = regexp.MustCompile(`^[a-f0-9]{64}$`)
	headerName  = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)
	queryString = regexp.MustCompile(`\?[^\s"]*`)
)

// archiveKinds are the parts of a backup, in the order they are taken and restored.
var archiveKinds = []string{"db", "files"}

type transfer struct {
	URL     string     `json:"url"`
	Headers headerList `json:"headers"`
	SHA256  string     `json:"sha256"`
}

// headerList also accepts [], which is how PHP encodes an empty map.
type headerList map[string]string

func (h *headerList) UnmarshalJSON(b []byte) error {
	if string(bytes.TrimSpace(b)) == "[]" {
		*h = nil
		return nil
	}
	return json.Unmarshal(b, (*map[string]string)(h))
}

type backupParams struct {
	Site      string              `json:"site"`
	Container string              `json:"container"`
	Key       string              `json:"key"`
	KeyID     uint64              `json:"key_id"`
	Uploads   map[string]transfer `json:"uploads"`
	Downloads map[string]transfer `json:"downloads"`
}

func (p *backupParams) validate(field string) ([]byte, error) {
	if !siteSlug.MatchString(p.Site) || !containerName.MatchString(p.Container) || !strings.HasPrefix(p.Container, "lifna-"+p.Site+"-") {
		return nil, errors.New("params.site and params.container must name a Lifna environment")
	}
	key, err := base64.StdEncoding.DecodeString(p.Key)
	if err != nil || len(key) != sealed.KeySize || p.KeyID == 0 {
		return nil, errors.New("params.key must be a base64 32-byte key with a key_id")
	}
	transfers := p.Uploads
	if field == "downloads" {
		transfers = p.Downloads
	}
	if len(transfers) != len(archiveKinds) {
		return nil, fmt.Errorf("params.%s must have db and files", field)
	}
	for _, kind := range archiveKinds {
		t, ok := transfers[kind]
		if !ok {
			return nil, fmt.Errorf("params.%s must have db and files", field)
		}
		if err := checkTransferURL(t.URL); err != nil {
			return nil, fmt.Errorf("params.%s.%s: %w", field, kind, err)
		}
		for name := range t.Headers {
			if !headerName.MatchString(name) || strings.EqualFold(name, "host") || strings.EqualFold(name, "content-length") {
				return nil, fmt.Errorf("params.%s.%s has a header Pods do not send", field, kind)
			}
		}
		if field == "downloads" && !sha256Hex.MatchString(t.SHA256) {
			return nil, fmt.Errorf("params.downloads.%s.sha256 is required", kind)
		}
	}
	return key, nil
}

// checkTransferURL allows HTTPS object storage, and plain HTTP only on the Pod itself.
func checkTransferURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil {
		return errors.New("url is not valid")
	}
	host := u.Hostname()
	local := host == "localhost" || (net.ParseIP(host) != nil && net.ParseIP(host).IsLoopback())
	if u.Scheme != "https" && !(u.Scheme == "http" && local) {
		return errors.New("url must use https")
	}
	return nil
}

// sqliteProbe finds the environment's SQLite file the way Core does: ask Drupal, then try
// Lifna's defaults. It prints nothing when there is no database yet.
const sqliteProbe = `cd /var/www/html
p="$(vendor/bin/drush php:eval 'echo \Drupal\Core\Database\Database::getConnection()->getConnectionOptions()["database"] ?? "";' 2>/dev/null || true)"
for f in "$p" /var/www/html/db/drupal.sqlite /var/www/html/web/sites/default/files/.ht.sqlite /var/www/html/public_html/sites/default/files/.ht.sqlite /var/www/html/sites/default/files/.ht.sqlite; do
    case "$f" in /var/www/html/*) ;; *) continue ;; esac
    if [ -f "$f" ] && [ "$(head -c 15 "$f" 2>/dev/null)" = "SQLite format 3" ]; then printf '%s' "$f"; exit 0; fi
done`

// driverProbe asks Drupal which database driver it uses, for sites whose database is not SQLite.
const driverProbe = `cd /var/www/html && vendor/bin/drush php:eval 'echo \Drupal\Core\Database\Database::getConnection()->driver();' 2>/dev/null || true`

// mysqlDump goes through drush, which reads the credentials from Drupal's own settings, so the
// Pod never handles the database password. drush dumps MySQL with --single-transaction.
const mysqlDump = `set -e
tmp="$(mktemp)"
trap 'rm -f "$tmp"' EXIT
vendor/bin/drush sql:dump > "$tmp"
test -s "$tmp"
gzip -c "$tmp"`

const mysqlRestore = `set -e
tmp="$(mktemp)"
trap 'rm -f "$tmp"' EXIT
gunzip -c > "$tmp"
test -s "$tmp"
vendor/bin/drush sql:drop -y
vendor/bin/drush sql:cli < "$tmp"`

// sqliteSnapshot copies the database with SQLite's online backup when it can, so a write during
// the backup can't leave a torn copy, and falls back to a plain copy like Core does.
const sqliteSnapshot = `set -e
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
if command -v sqlite3 >/dev/null 2>&1; then
    sqlite3 "$1" ".backup '$tmp/db.sqlite'"
elif php -r 'exit(class_exists("SQLite3") ? 0 : 1);' 2>/dev/null; then
    php -r '$s = new SQLite3($argv[1], SQLITE3_OPEN_READONLY); $d = new SQLite3($argv[2]); exit($s->backup($d) ? 0 : 1);' "$1" "$tmp/db.sqlite"
else
    cp "$1" "$tmp/db.sqlite"
fi
test -s "$tmp/db.sqlite"
gzip -c "$tmp/db.sqlite"`

const filesArchive = `set -e
mkdir -p "$1/sites/default/files"
tar -czf - -C "$1/sites/default" files`

const sqliteRestore = `set -e
mkdir -p "$(dirname "$1")"
gunzip -c > "$1.restore"
test -s "$1.restore"
chown www-data:www-data "$1.restore"
mv "$1.restore" "$1"
rm -f "$1-wal" "$1-shm" "$1-journal"`

// filesRestore matches Core's own restore, so a Pod accepts archives from either side.
const filesRestore = `set -e
sites_default="$1/sites/default"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$sites_default"
tar -xzf - -C "$tmp"
source_dir=""
for candidate in "$tmp/files" "$tmp/web/sites/default/files" "$tmp/public_html/sites/default/files" "$tmp/sites/default/files"; do
    if [ -d "$candidate" ]; then source_dir="$candidate"; break; fi
done
if [ -z "$source_dir" ]; then echo "Files archive did not contain a Drupal files directory." >&2; exit 1; fi
rm -rf "$sites_default/files"
mv "$source_dir" "$sites_default/files"`

func findSQLite(ctx context.Context, d Docker, container string) (string, error) {
	res, err := d.Exec(ctx, nil, "exec", "-u", "www-data", container, "sh", "-c", sqliteProbe)
	if err != nil {
		return "", err
	}
	path := strings.TrimSpace(string(res.Stdout))
	if path == "" {
		return "", nil
	}
	if !sqlitePath.MatchString(path) || strings.Contains(path, "..") {
		return "", fmt.Errorf("refusing database path %q", path)
	}
	return path, nil
}

// database says how to take and restore the environment's database: a SQLite file, or MySQL/MariaDB
// through drush. kind is "" when Drupal has no database yet.
type database struct {
	kind string
	path string
}

func findDatabase(ctx context.Context, d Docker, container string) (database, error) {
	path, err := findSQLite(ctx, d, container)
	if err != nil || path != "" {
		return database{kind: "sqlite", path: path}, err
	}
	res, err := d.Exec(ctx, nil, "exec", "-u", "www-data", container, "sh", "-c", driverProbe)
	if err != nil {
		return database{}, err
	}
	if strings.TrimSpace(string(res.Stdout)) == "mysql" {
		return database{kind: "mysql"}, nil
	}
	return database{}, nil
}

func (db database) dumpArgs(container string) []string {
	if db.kind == "mysql" {
		return []string{"exec", "-u", "www-data", "-w", "/var/www/html", "-e", "HOME=/tmp", container, "sh", "-c", mysqlDump}
	}
	return []string{"exec", "-u", "www-data", container, "sh", "-c", sqliteSnapshot, "sh", db.path}
}

func (db database) restoreArgs(container string) []string {
	if db.kind == "mysql" {
		return []string{"exec", "-i", "-u", "www-data", "-w", "/var/www/html", "-e", "HOME=/tmp", container, "sh", "-c", mysqlRestore}
	}
	return []string{"exec", "-i", "-u", "root", container, "sh", "-c", sqliteRestore, "sh", db.path}
}

func (db database) result() map[string]any {
	if db.kind == "mysql" {
		return map[string]any{"database_driver": "mysql"}
	}
	return map[string]any{"database_driver": "sqlite", "database_path": db.path}
}

// isSQLiteArchive reports whether a gzipped database archive holds a SQLite file rather than SQL.
func isSQLiteArchive(path string) (bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer f.Close()
	zr, err := gzip.NewReader(bufio.NewReader(f))
	if err != nil {
		return false, err
	}
	head := make([]byte, 15)
	n, _ := io.ReadFull(zr, head)
	return string(head[:n]) == "SQLite format 3", nil
}

func environmentReady(ctx context.Context, d Docker, p *backupParams) (string, error) {
	exists, err := ownedBy(ctx, d, p.Container, p.Site)
	if err != nil {
		return "", err
	}
	if !exists {
		return "", fmt.Errorf("%s does not exist on this Pod", p.Container)
	}
	return waitForDocroot(ctx, d, p.Container, time.Now().Add(30*time.Second))
}

func environmentBackup(d StreamDocker, client *http.Client) Handler {
	return func(ctx context.Context, raw json.RawMessage, r Reporter) (map[string]any, error) {
		var p backupParams
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, fmt.Errorf("params: %w", err)
		}
		key, err := p.validate("uploads")
		if err != nil {
			return nil, err
		}
		r.Progress("prepare", 5)
		docroot, err := environmentReady(ctx, d, &p)
		if err != nil {
			return nil, err
		}
		db, err := findDatabase(ctx, d, p.Container)
		if err != nil {
			return nil, err
		}
		if db.kind == "" {
			return nil, errors.New("this environment has no database to back up yet; finish the Drupal installer first")
		}

		dir, err := os.MkdirTemp("", "lifna-backup-")
		if err != nil {
			return nil, err
		}
		defer os.RemoveAll(dir)

		commands := map[string][]string{
			"db":    db.dumpArgs(p.Container),
			"files": {"exec", "-u", "www-data", p.Container, "sh", "-c", filesArchive, "sh", docroot},
		}
		result := db.result()
		for i, kind := range archiveKinds {
			r.Progress("archive "+kind, 10+i*40)
			path := dir + "/" + kind + ".enc"
			size, sum, err := sealFromContainer(ctx, d, commands[kind], path, key, p.KeyID)
			if err != nil {
				return nil, fmt.Errorf("%s archive: %w", kind, err)
			}
			r.Progress("upload "+kind, 30+i*40)
			if err := upload(ctx, client, p.Uploads[kind], path, size); err != nil {
				return nil, fmt.Errorf("%s upload: %w", kind, err)
			}
			r.Log("info", fmt.Sprintf("uploaded %s archive (%d bytes)", kind, size))
			result[kind] = map[string]any{"bytes": size, "sha256": sum}
		}
		return result, nil
	}
}

// sealFromContainer runs an archiving command in the container and encrypts its output to path.
func sealFromContainer(ctx context.Context, d Streamer, args []string, path string, key []byte, keyID uint64) (int64, string, error) {
	out, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return 0, "", err
	}
	defer out.Close()
	hash := sha256.New()
	counter := &countingWriter{w: io.MultiWriter(out, hash)}

	pr, pw := io.Pipe()
	sealErr := make(chan error, 1)
	plain := &countingWriter{w: pw}
	go func() {
		err := sealed.Encrypt(counter, pr, key, keyID)
		_ = pr.CloseWithError(err)
		sealErr <- err
	}()
	code, stderr, runErr := d.Stream(ctx, nil, plain, args...)
	_ = pw.Close()
	if err := <-sealErr; err != nil {
		return 0, "", err
	}
	if runErr != nil {
		return 0, "", runErr
	}
	if code != 0 {
		return 0, "", fmt.Errorf("exit %d: %s", code, truncate(stderr))
	}
	if plain.n == 0 {
		return 0, "", errors.New("the archive was empty")
	}
	if err := out.Sync(); err != nil {
		return 0, "", err
	}
	return counter.n, hex.EncodeToString(hash.Sum(nil)), nil
}

type countingWriter struct {
	w io.Writer
	n int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

func upload(ctx context.Context, client *http.Client, t transfer, path string, size int64) error {
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Duration(attempt) * 3 * time.Second):
			}
		}
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPut, t.URL, f)
		if err != nil {
			f.Close()
			return err
		}
		req.ContentLength = size
		for k, v := range t.Headers {
			req.Header.Set(k, v)
		}
		resp, err := client.Do(req)
		f.Close()
		if err != nil {
			lastErr = errors.New(redactURL(err.Error()))
			continue
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return nil
		}
		lastErr = fmt.Errorf("storage answered HTTP %d", resp.StatusCode)
		if resp.StatusCode < 500 {
			return lastErr
		}
	}
	return lastErr
}

// redactURL keeps presigned query strings, which work as credentials, out of logs sent to Core.
func redactURL(s string) string {
	return queryString.ReplaceAllString(s, "?…")
}

func environmentRestore(d StreamDocker, client *http.Client) Handler {
	return func(ctx context.Context, raw json.RawMessage, r Reporter) (map[string]any, error) {
		var p backupParams
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, fmt.Errorf("params: %w", err)
		}
		key, err := p.validate("downloads")
		if err != nil {
			return nil, err
		}
		r.Progress("prepare", 5)
		docroot, err := environmentReady(ctx, d, &p)
		if err != nil {
			return nil, err
		}

		dir, err := os.MkdirTemp("", "lifna-restore-")
		if err != nil {
			return nil, err
		}
		defer os.RemoveAll(dir)

		// Everything is downloaded, decrypted and checked before the site is touched.
		plain := map[string]string{}
		for i, kind := range archiveKinds {
			r.Progress("download "+kind, 10+i*20)
			path, err := fetchAndOpen(ctx, client, p.Downloads[kind], dir, kind, key, p.KeyID)
			if err != nil {
				return nil, fmt.Errorf("%s archive: %w", kind, err)
			}
			plain[kind] = path
		}

		db, err := findDatabase(ctx, d, p.Container)
		if err != nil {
			return nil, err
		}
		if db.kind == "" {
			db = database{kind: "sqlite", path: "/var/www/html/db/drupal.sqlite"}
		}
		sqliteArchive, err := isSQLiteArchive(plain["db"])
		if err != nil {
			return nil, fmt.Errorf("db archive: %w", err)
		}
		if sqliteArchive != (db.kind == "sqlite") {
			return nil, fmt.Errorf("this backup's database does not match this environment's (%s)", db.kind)
		}
		steps := []struct {
			kind string
			args []string
		}{
			{"db", db.restoreArgs(p.Container)},
			{"files", []string{"exec", "-i", "-u", "www-data", p.Container, "sh", "-c", filesRestore, "sh", docroot}},
		}
		for i, step := range steps {
			r.Progress("restore "+step.kind, 60+i*20)
			f, err := os.Open(plain[step.kind])
			if err != nil {
				return nil, err
			}
			code, stderr, err := d.Stream(ctx, bufio.NewReader(f), io.Discard, step.args...)
			f.Close()
			if err != nil {
				return nil, fmt.Errorf("%s restore: %w", step.kind, err)
			}
			if code != 0 {
				return nil, fmt.Errorf("%s restore: exit %d: %s", step.kind, code, truncate(stderr))
			}
			r.Log("info", "restored "+step.kind)
		}
		result := db.result()
		result["restored"] = true
		return result, nil
	}
}

// fetchAndOpen downloads one archive, checks its hash, decrypts it and checks the gzip stream.
func fetchAndOpen(ctx context.Context, client *http.Client, t transfer, dir, kind string, key []byte, keyID uint64) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, t.URL, nil)
	if err != nil {
		return "", err
	}
	for k, v := range t.Headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", errors.New(redactURL(err.Error()))
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("storage answered HTTP %d", resp.StatusCode)
	}
	encPath := dir + "/" + kind + ".enc"
	enc, err := os.OpenFile(encPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return "", err
	}
	hash := sha256.New()
	_, err = io.Copy(io.MultiWriter(enc, hash), resp.Body)
	enc.Close()
	if err != nil {
		return "", err
	}
	if hex.EncodeToString(hash.Sum(nil)) != t.SHA256 {
		return "", errors.New("download does not match the backup's checksum")
	}

	plainPath := dir + "/" + kind + ".gz"
	in, err := os.Open(encPath)
	if err != nil {
		return "", err
	}
	defer in.Close()
	out, err := os.OpenFile(plainPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return "", err
	}
	err = sealed.Decrypt(out, bufio.NewReader(in), key, keyID)
	out.Close()
	_ = os.Remove(encPath)
	if err != nil {
		return "", err
	}
	if err := checkGzip(plainPath); err != nil {
		return "", err
	}
	return plainPath, nil
}

func checkGzip(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	zr, err := gzip.NewReader(bufio.NewReader(f))
	if err != nil {
		return errors.New("archive is not gzip")
	}
	if _, err := io.Copy(io.Discard, zr); err != nil {
		return errors.New("archive is damaged")
	}
	return zr.Close()
}
