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
	"slices"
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
	sha256Hex   = regexp.MustCompile(`^[a-f0-9]{64}$`)
	headerName  = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)
	queryString = regexp.MustCompile(`\?[^\s"]*`)
)

// archiveKinds are the parts of a backup, in the order they are taken and restored.
var archiveKinds = []string{"db", "files"}

// copyKinds are what environment.backup@2 can take, for a copy that isn't a restore point. The
// site's own code is only ever copied out: restores leave it alone.
var copyKinds = []string{"db", "files", "code"}

type transfer struct {
	URL     string     `json:"url"`
	Headers headerList `json:"headers"`
	SHA256  string     `json:"sha256"`
	Bytes   int64      `json:"bytes"`
}

func (t transfer) validate() error {
	if err := checkTransferURL(t.URL); err != nil {
		return err
	}
	for name := range t.Headers {
		if !headerName.MatchString(name) || strings.EqualFold(name, "host") || strings.EqualFold(name, "content-length") {
			return errors.New("has a header Pods do not send")
		}
	}
	return nil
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
	// Scrub is only for copies. A restore point always keeps everything.
	Scrub *scrubParams `json:"scrub"`
}

func (p *backupParams) validate(field string) ([]byte, error) {
	if p.Scrub != nil {
		return nil, errors.New("params.scrub is only for environment.backup@2")
	}
	key, err := p.validateKey()
	if err != nil {
		return nil, err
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
		if err := t.validate(); err != nil {
			return nil, fmt.Errorf("params.%s.%s: %w", field, kind, err)
		}
		if field == "downloads" && !sha256Hex.MatchString(t.SHA256) {
			return nil, fmt.Errorf("params.downloads.%s.sha256 is required", kind)
		}
	}
	return key, nil
}

// validateCopy accepts any choice of db, files and code.
func (p *backupParams) validateCopy() ([]byte, error) {
	key, err := p.validateKey()
	if err != nil {
		return nil, err
	}
	if len(p.Uploads) == 0 {
		return nil, errors.New("params.uploads must have db, files or code")
	}
	for kind, t := range p.Uploads {
		if !slices.Contains(copyKinds, kind) {
			return nil, errors.New("params.uploads must have db, files or code")
		}
		if err := t.validate(); err != nil {
			return nil, fmt.Errorf("params.uploads.%s: %w", kind, err)
		}
	}
	if err := p.Scrub.validate(); err != nil {
		return nil, err
	}
	return key, nil
}

func (p *backupParams) validateKey() ([]byte, error) {
	if !siteSlug.MatchString(p.Site) || !containerName.MatchString(p.Container) || !strings.HasPrefix(p.Container, "lifna-"+p.Site+"-") {
		return nil, errors.New("params.site and params.container must name a Lifna environment")
	}
	key, err := base64.StdEncoding.DecodeString(p.Key)
	if err != nil || len(key) != sealed.KeySize || p.KeyID == 0 {
		return nil, errors.New("params.key must be a base64 32-byte key with a key_id")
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

// driverProbe asks Drupal which database driver it uses; MariaDB reports "mysql". The marker
// sets the answer apart from anything else drush or PHP prints to stdout, such as deprecation
// notices from older contrib modules.
const driverProbe = `vendor/bin/drush php:eval 'echo "\nlifna-db-driver:" . \Drupal\Core\Database\Database::getConnection()->driver() . "\n";'`

const driverMarker = "lifna-db-driver:"

// mysqlDump goes through drush, which reads the credentials from Drupal's own settings, so the
// Pod never handles the database password. drush dumps MySQL with --single-transaction. The dump
// goes straight to a file and drush's own stdout to stderr, so PHP notices printed while drush
// boots can't end up in the SQL or in front of the gzip stream.
const mysqlDump = `set -e
tmp="$(mktemp)"
trap 'rm -f "$tmp"' EXIT
vendor/bin/drush sql:dump --result-file="$tmp" >&2
test -s "$tmp"
gzip -c "$tmp"`

const mysqlRestore = `set -e
tmp="$(mktemp)"
trap 'rm -f "$tmp"' EXIT
gunzip -c > "$tmp"
test -s "$tmp"
vendor/bin/drush sql:drop -y
vendor/bin/drush sql:cli < "$tmp"`

const filesArchive = `set -e
mkdir -p "$1/sites/default/files"
tar -czf - --exclude='files/.lifna-restore.*' -C "$1/sites/default" files`

// codeArchive leaves out what a copy of the code must not carry: the uploads and database that have
// archives of their own, what Composer puts back, git's history and anything that can hold a secret.
// Core applies the same list to sites it hosts itself.
const codeArchive = `set -e
tar -czf - \
    --exclude=./db --exclude=./web/sites/default/files --exclude=./public_html/sites/default/files --exclude=./sites/default/files \
    --exclude=./.git --exclude=./vendor --exclude='./.lifna-runner-*' \
    --exclude=.env --exclude='.env.*' --exclude=.ssh --exclude=.aws --exclude=.netrc --exclude=.htpasswd --exclude=auth.json \
    --exclude=private --exclude=private_files --exclude='*.pem' --exclude='*.key' --exclude='*.p12' --exclude='*.pfx' \
    --exclude=id_rsa --exclude=id_ed25519 --exclude=settings.php --exclude='settings.*.php' --exclude=lifna.settings.php \
    -C "$1" .`

// filesRestore accepts archives from either side: a Pod's own, and the layouts Core has used. It
// unpacks inside the files folder and swaps what is in it, because Drupal makes sites/default
// read-only and then the folder itself can't be removed or replaced. Making folders writable is only
// tried: files that root left behind can't be changed, but they can be deleted.
const filesRestore = `set -e
files="$1/sites/default/files"
mkdir -p "$files"
tmp="$(mktemp -d "$files/.lifna-restore.XXXXXX")"
trap 'chmod -R u+w "$tmp"; rm -rf "$tmp"' EXIT
tar -xzf - -C "$tmp"
source_dir=""
for candidate in "$tmp/files" "$tmp/web/sites/default/files" "$tmp/public_html/sites/default/files" "$tmp/sites/default/files"; do
    if [ -d "$candidate" ]; then source_dir="$candidate"; break; fi
done
if [ -z "$source_dir" ]; then echo "Files archive did not contain a Drupal files directory." >&2; exit 1; fi
find "$files" -mindepth 1 -maxdepth 1 ! -path "$tmp" -exec chmod -R u+w {} + 2>/dev/null || true
find "$files" -mindepth 1 -maxdepth 1 ! -path "$tmp" -exec rm -rf {} +
chmod -R u+w "$source_dir"
find "$source_dir" -mindepth 1 -maxdepth 1 -exec mv -t "$files" {} +`

func dbDumpArgs(container string) []string {
	return []string{"exec", "-u", "www-data", "-w", "/var/www/html", "-e", "HOME=/tmp", container, "sh", "-c", mysqlDump}
}

func filesArchiveArgs(container, docroot string) []string {
	return []string{"exec", "-u", "www-data", container, "sh", "-c", filesArchive, "sh", docroot}
}

func codeArchiveArgs(container string) []string {
	return []string{"exec", "-u", "www-data", container, "sh", "-c", codeArchive, "sh", "/var/www/html"}
}

func dbRestoreArgs(container string) []string {
	return []string{"exec", "-i", "-u", "www-data", "-w", "/var/www/html", "-e", "HOME=/tmp", container, "sh", "-c", mysqlRestore}
}

func filesRestoreArgs(container, docroot string) []string {
	return []string{"exec", "-i", "-u", "www-data", container, "sh", "-c", filesRestore, "sh", docroot}
}

// checkMariaDB makes sure Drupal is installed on MariaDB, the only database Lifna runs.
func checkMariaDB(ctx context.Context, d Docker, container string) error {
	res, err := d.Exec(ctx, nil, driverProbeArgs(container)...)
	if err != nil {
		return err
	}
	// A failed drush never passes, whatever it printed before failing.
	if res.ExitCode != 0 {
		if noDatabaseConfigured(res) {
			return errors.New("this environment has no MariaDB database yet; finish the Drupal installer first")
		}
		return fmt.Errorf("drush could not report the database driver: %s", probeDiagnostic(res))
	}
	driver, found := probedDriver(string(res.Stdout))
	switch {
	case driver == "mysql":
		return nil
	case found && driver != "":
		return fmt.Errorf("this environment's Drupal uses the %s database driver, not MariaDB", driver)
	default:
		// Drush says nothing and exits 0 when the site's own code ends the request early, so this
		// is not evidence that the database is missing.
		return fmt.Errorf("drush finished without reporting the database driver: %s", probeDiagnostic(res))
	}
}

// noDatabaseConfigured recognises Drupal's ConnectionNotDefinedException, the only answer that
// means settings.php has no database at all.
func noDatabaseConfigured(res ExecResult) bool {
	return bytes.Contains(res.Stderr, []byte(connectionNotDefined)) || bytes.Contains(res.Stdout, []byte(connectionNotDefined))
}

const connectionNotDefined = "The specified database connection is not defined"

func driverProbeArgs(container string) []string {
	return []string{"exec", "-u", "www-data", "-w", "/var/www/html", "-e", "HOME=/tmp", container, "sh", "-c", driverProbe}
}

// probedDriver reads the driver from the last line that is exactly the marker and a value.
func probedDriver(stdout string) (string, bool) {
	lines := strings.Split(stdout, "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(lines[i])
		if value, ok := strings.CutPrefix(line, driverMarker); ok && driverName.MatchString(value) {
			return value, true
		}
	}
	return "", false
}

var driverName = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)

const maxDiagnosticBytes = 500

// probeDiagnostic explains a failed probe from stderr, or stdout when stderr is empty. Drupal's
// exceptions can quote connection settings, so anything credential-shaped is masked before it
// goes to Core.
func probeDiagnostic(res ExecResult) string {
	text := lastLines(string(res.Stderr), 3)
	if text == "" {
		text = lastLines(string(res.Stdout), 3)
	}
	text = redactCredentials(text)
	if len(text) > maxDiagnosticBytes {
		text = "…" + strings.ToValidUTF8(text[len(text)-maxDiagnosticBytes:], "")
	}
	if text == "" {
		return fmt.Sprintf("exit %d", res.ExitCode)
	}
	return fmt.Sprintf("exit %d: %s", res.ExitCode, text)
}

func lastLines(s string, n int) string {
	var keep []string
	for _, line := range strings.Split(s, "\n") {
		if line = strings.TrimSpace(line); line != "" {
			keep = append(keep, line)
		}
	}
	if len(keep) > n {
		keep = keep[len(keep)-n:]
	}
	return strings.Join(keep, " / ")
}

var (
	urlUserinfo = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://)[^/\s@]+@`)
	secretPair  = regexp.MustCompile(`(?i)((?:password|passwd|pass|pwd|secret|token)['"]?\s*(?:=>|=|:)\s*)('[^']*'|"[^"]*"|[^\s,;)]+)`)
)

func redactCredentials(s string) string {
	s = urlUserinfo.ReplaceAllString(s, "$1…@")
	return secretPair.ReplaceAllString(s, "$1…")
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
	return takeBackup(d, client, func(p *backupParams) ([]byte, error) { return p.validate("uploads") })
}

// environmentCopy is environment.backup@2: the same sealed archives, but only the ones asked for, and
// with personal data removed from the database when Core sends rules for it.
func environmentCopy(d StreamDocker, client *http.Client) Handler {
	return takeBackup(d, client, (*backupParams).validateCopy)
}

func takeBackup(d StreamDocker, client *http.Client, validate func(*backupParams) ([]byte, error)) Handler {
	return func(ctx context.Context, raw json.RawMessage, r Reporter) (map[string]any, error) {
		var p backupParams
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, fmt.Errorf("params: %w", err)
		}
		key, err := validate(&p)
		if err != nil {
			return nil, err
		}
		r.Progress("prepare", 5)
		docroot, err := environmentReady(ctx, d, &p)
		if err != nil {
			return nil, err
		}
		if _, ok := p.Uploads["db"]; ok {
			if err := checkMariaDB(ctx, d, p.Container); err != nil {
				return nil, err
			}
		}

		dir, err := os.MkdirTemp("", "lifna-backup-")
		if err != nil {
			return nil, err
		}
		defer os.RemoveAll(dir)

		commands := map[string][]string{
			"db":    dbDumpArgs(p.Container),
			"files": filesArchiveArgs(p.Container, docroot),
			"code":  codeArchiveArgs(p.Container),
		}
		result := map[string]any{}
		step, done := 80/len(p.Uploads), 10
		for _, kind := range copyKinds {
			target, wanted := p.Uploads[kind]
			if !wanted {
				continue
			}
			r.Progress("archive "+kind, done)
			path := dir + "/" + kind + ".enc"
			produce := func(w io.Writer) error { return streamFromContainer(ctx, d, commands[kind], w) }
			if kind == "db" && p.Scrub != nil {
				plain := dir + "/db.gz"
				if err := saveFromContainer(ctx, d, commands[kind], plain); err != nil {
					return nil, fmt.Errorf("db archive: %w", err)
				}
				r.Progress("scrub db", done+step/4)
				applied, skipped, err := scrubArchive(ctx, d, p.Site, plain, p.Scrub.Rules)
				if err != nil {
					return nil, fmt.Errorf("personal data could not be removed, so nothing was copied: %w", err)
				}
				result["scrub"] = map[string]any{"applied": applied, "skipped": skipped}
				produce = func(w io.Writer) error { return copyFile(w, plain) }
			}
			size, sum, err := seal(path, key, p.KeyID, produce)
			if err != nil {
				return nil, fmt.Errorf("%s archive: %w", kind, err)
			}
			_ = os.Remove(dir + "/" + kind + ".gz")
			r.Progress("upload "+kind, done+step/2)
			if err := upload(ctx, client, target, path, size); err != nil {
				return nil, fmt.Errorf("%s upload: %w", kind, err)
			}
			_ = os.Remove(path)
			done += step
			r.Log("info", fmt.Sprintf("uploaded %s archive (%d bytes)", kind, size))
			result[kind] = map[string]any{"bytes": size, "sha256": sum}
		}
		return result, nil
	}
}

// seal encrypts what produce writes to path.
func seal(path string, key []byte, keyID uint64, produce func(io.Writer) error) (int64, string, error) {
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
	produceErr := produce(plain)
	_ = pw.Close()
	if err := <-sealErr; err != nil {
		return 0, "", err
	}
	if produceErr != nil {
		return 0, "", produceErr
	}
	if plain.n == 0 {
		return 0, "", errors.New("the archive was empty")
	}
	if err := out.Sync(); err != nil {
		return 0, "", err
	}
	return counter.n, hex.EncodeToString(hash.Sum(nil)), nil
}

// streamFromContainer runs an archiving command in the container and writes its output to w.
func streamFromContainer(ctx context.Context, d Streamer, args []string, w io.Writer) error {
	code, stderr, err := d.Stream(ctx, nil, w, args...)
	if err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("exit %d: %s", code, truncate(stderr))
	}
	return nil
}

func copyFile(w io.Writer, path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = io.Copy(w, f)
	return err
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

		if err := checkMariaDB(ctx, d, p.Container); err != nil {
			return nil, err
		}
		steps := []struct {
			kind string
			args []string
		}{
			{"db", dbRestoreArgs(p.Container)},
			{"files", filesRestoreArgs(p.Container, docroot)},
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
		return map[string]any{"restored": true}, nil
	}
}

// fetchAndOpen downloads one archive, checks its hash, decrypts it and checks the gzip stream.
func fetchAndOpen(ctx context.Context, client *http.Client, t transfer, dir, kind string, key []byte, keyID uint64) (string, error) {
	encPath := dir + "/" + kind + ".enc"
	if err := download(ctx, client, t, encPath); err != nil {
		return "", err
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
