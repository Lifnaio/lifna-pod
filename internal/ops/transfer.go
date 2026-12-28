package ops

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"strings"
	"syscall"
)

// environment.export and environment.import move a site's data between a developer's machine and
// its environment. Unlike a backup, the archives are plain gzip, because the developer's machine
// reads and writes them: Core hands out short-lived links and deletes the archives afterwards.

type transferParams struct {
	Site      string              `json:"site"`
	Container string              `json:"container"`
	Uploads   map[string]transfer `json:"uploads"`
	Downloads map[string]transfer `json:"downloads"`
	// Scrub is nil for a copy that keeps everything.
	Scrub *scrubParams `json:"scrub"`
}

type scrubParams struct {
	Rules []scrubRule `json:"rules"`
}

func (s *scrubParams) validate() error {
	if s == nil {
		return nil
	}
	for _, rule := range s.Rules {
		if !ruleName.MatchString(rule.Name) || strings.TrimSpace(rule.SQL) == "" {
			return errors.New("params.scrub.rules each need a name and sql")
		}
	}
	return nil
}

func (p *transferParams) validate(transfers map[string]transfer, field string) error {
	if !siteSlug.MatchString(p.Site) || !containerName.MatchString(p.Container) || !strings.HasPrefix(p.Container, "lifna-"+p.Site+"-") {
		return errors.New("params.site and params.container must name a Lifna environment")
	}
	if len(transfers) == 0 {
		return fmt.Errorf("params.%s must have db, files or both", field)
	}
	for kind, t := range transfers {
		if kind != "db" && kind != "files" {
			return fmt.Errorf("params.%s must have db, files or both", field)
		}
		if err := t.validate(); err != nil {
			return fmt.Errorf("params.%s.%s: %w", field, kind, err)
		}
		if field == "downloads" && (!sha256Hex.MatchString(t.SHA256) || t.Bytes <= 0) {
			return fmt.Errorf("params.downloads.%s needs sha256 and bytes", kind)
		}
	}
	return p.Scrub.validate()
}

func environmentExport(d StreamDocker, client *http.Client) Handler {
	return func(ctx context.Context, raw json.RawMessage, r Reporter) (map[string]any, error) {
		var p transferParams
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, fmt.Errorf("params: %w", err)
		}
		if err := p.validate(p.Uploads, "uploads"); err != nil {
			return nil, err
		}
		r.Progress("prepare", 5)
		docroot, err := environmentReady(ctx, d, &backupParams{Site: p.Site, Container: p.Container})
		if err != nil {
			return nil, err
		}
		dir, err := os.MkdirTemp("", "lifna-export-")
		if err != nil {
			return nil, err
		}
		defer os.RemoveAll(dir)

		result := map[string]any{}
		for i, kind := range archiveKinds {
			target, wanted := p.Uploads[kind]
			if !wanted {
				continue
			}
			archive := dir + "/" + kind + ".gz"
			r.Progress("archive "+kind, 10+i*45)
			if kind == "db" {
				if err := checkMariaDB(ctx, d, p.Container); err != nil {
					return nil, err
				}
				if err := saveFromContainer(ctx, d, dbDumpArgs(p.Container), archive); err != nil {
					return nil, fmt.Errorf("db archive: %w", err)
				}
				if p.Scrub != nil {
					r.Progress("scrub db", 25)
					applied, skipped, err := scrubArchive(ctx, d, p.Site, archive, p.Scrub.Rules)
					if err != nil {
						return nil, fmt.Errorf("personal data could not be removed, so nothing was copied: %w", err)
					}
					result["scrub"] = map[string]any{"applied": applied, "skipped": skipped}
				}
			} else if err := saveFromContainer(ctx, d, filesArchiveArgs(p.Container, docroot), archive); err != nil {
				return nil, fmt.Errorf("files archive: %w", err)
			}
			size, sum, err := measure(archive)
			if err != nil {
				return nil, err
			}
			r.Progress("upload "+kind, 40+i*45)
			if err := upload(ctx, client, target, archive, size); err != nil {
				return nil, fmt.Errorf("%s upload: %w", kind, err)
			}
			_ = os.Remove(archive)
			result[kind] = map[string]any{"bytes": size, "sha256": sum}
		}
		return result, nil
	}
}

// scrubArchive replaces the dump at archive with one that has no personal data in it.
func scrubArchive(ctx context.Context, d StreamDocker, site, archive string, rules []scrubRule) (applied, skipped []string, err error) {
	scratch, drop, err := openScratch(ctx, d, site)
	if err != nil {
		return nil, nil, err
	}
	defer drop()
	if err := scratch.load(ctx, archive); err != nil {
		return nil, nil, err
	}
	// The unscrubbed dump is gone before anything can be uploaded from its path.
	if err := os.Remove(archive); err != nil {
		return nil, nil, err
	}
	if applied, skipped, err = scratch.scrub(ctx, rules); err != nil {
		return nil, nil, err
	}
	return applied, skipped, scratch.dump(ctx, archive)
}

func environmentImport(d StreamDocker, client *http.Client) Handler {
	return func(ctx context.Context, raw json.RawMessage, r Reporter) (map[string]any, error) {
		var p transferParams
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, fmt.Errorf("params: %w", err)
		}
		if err := p.validate(p.Downloads, "downloads"); err != nil {
			return nil, err
		}
		// Core puts the backup back only when the site may have been changed.
		changed := map[string]any{"changed": false}
		r.Progress("prepare", 5)
		docroot, err := environmentReady(ctx, d, &backupParams{Site: p.Site, Container: p.Container})
		if err != nil {
			return changed, err
		}
		dir, err := os.MkdirTemp("", "lifna-import-")
		if err != nil {
			return changed, err
		}
		defer os.RemoveAll(dir)
		var total int64
		for _, t := range p.Downloads {
			total += t.Bytes
		}
		if err := checkRoom(dir, total); err != nil {
			return changed, err
		}

		// Everything is downloaded, checked and tried out before the site is touched.
		for i, kind := range archiveKinds {
			t, wanted := p.Downloads[kind]
			if !wanted {
				continue
			}
			r.Progress("download "+kind, 10+i*10)
			if err := download(ctx, client, t, dir+"/"+kind+".gz"); err != nil {
				return changed, fmt.Errorf("%s archive: %w", kind, err)
			}
		}
		if _, ok := p.Downloads["files"]; ok {
			r.Progress("check files", 30)
			if err := checkFilesArchive(dir + "/files.gz"); err != nil {
				return changed, fmt.Errorf("files archive: %w", err)
			}
		}
		if _, ok := p.Downloads["db"]; ok {
			if err := checkMariaDB(ctx, d, p.Container); err != nil {
				return changed, err
			}
			r.Progress("try out db", 35)
			if err := tryOut(ctx, d, p.Site, dir+"/db.gz"); err != nil {
				return changed, fmt.Errorf("the database could not be imported, so nothing was changed: %w", err)
			}
		}

		changed["changed"] = true
		if _, ok := p.Downloads["db"]; ok {
			r.Progress("import db", 60)
			if err := importDatabase(ctx, d, p.Container, dir+"/db.gz"); err != nil {
				return changed, fmt.Errorf("db import: %w", err)
			}
			r.Log("info", "imported db")
		}
		if _, ok := p.Downloads["files"]; ok {
			r.Progress("import files", 80)
			if err := feed(ctx, d, filesRestoreArgs(p.Container, docroot), dir+"/files.gz"); err != nil {
				return changed, fmt.Errorf("files import: %w", err)
			}
			r.Log("info", "imported files")
		}
		return changed, nil
	}
}

func tryOut(ctx context.Context, d StreamDocker, site, archive string) error {
	scratch, drop, err := openScratch(ctx, d, site)
	if err != nil {
		return err
	}
	defer drop()
	return scratch.load(ctx, archive)
}

// importDatabase streams the dump into Drupal's own database, as the environment's own user.
func importDatabase(ctx context.Context, d Streamer, container, archive string) error {
	f, err := os.Open(archive)
	if err != nil {
		return err
	}
	defer f.Close()
	zr, err := gzip.NewReader(bufio.NewReader(f))
	if err != nil {
		return errors.New("archive is not gzip")
	}
	defer zr.Close()
	pr, pw := io.Pipe()
	defer pr.Close()
	go func() {
		zw := gzip.NewWriter(pw)
		_, err := io.Copy(zw, io.MultiReader(strings.NewReader(sandboxLine), withoutDefiners(zr)))
		if err == nil {
			err = zw.Close()
		}
		_ = pw.CloseWithError(err)
	}()
	code, stderr, err := d.Stream(ctx, pr, io.Discard, dbRestoreArgs(container)...)
	if err != nil {
		return err
	}
	if code != 0 {
		return sqlError(stderr)
	}
	return nil
}

func feed(ctx context.Context, d Streamer, args []string, archive string) error {
	f, err := os.Open(archive)
	if err != nil {
		return err
	}
	defer f.Close()
	return run(ctx, d, bufio.NewReader(f), args)
}

func run(ctx context.Context, d Streamer, stdin io.Reader, args []string) error {
	code, stderr, err := d.Stream(ctx, stdin, io.Discard, args...)
	if err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("exit %d: %s", code, truncate(stderr))
	}
	return nil
}

func saveFromContainer(ctx context.Context, d Streamer, args []string, archive string) error {
	f, err := os.OpenFile(archive, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	out := &countingWriter{w: f}
	if err := streamFromContainer(ctx, d, args, out); err != nil {
		return err
	}
	if out.n == 0 {
		return errors.New("the archive was empty")
	}
	return f.Sync()
}

func measure(archive string) (int64, string, error) {
	f, err := os.Open(archive)
	if err != nil {
		return 0, "", err
	}
	defer f.Close()
	hash := sha256.New()
	n, err := io.Copy(hash, f)
	return n, hex.EncodeToString(hash.Sum(nil)), err
}

// checkFilesArchive accepts folders and regular files under files/ only. A link could make the
// site publish something outside its public files.
func checkFilesArchive(archive string) error {
	f, err := os.Open(archive)
	if err != nil {
		return err
	}
	defer f.Close()
	zr, err := gzip.NewReader(bufio.NewReader(f))
	if err != nil {
		return errors.New("archive is not gzip")
	}
	defer zr.Close()
	tr := tar.NewReader(zr)
	found := false
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return errors.New("archive is damaged")
		}
		name := strings.TrimPrefix(h.Name, "./")
		if h.Typeflag != tar.TypeReg && h.Typeflag != tar.TypeDir {
			return fmt.Errorf("%s is a link or a special file, which can't be uploaded", truncate(h.Name))
		}
		if strings.HasPrefix(h.Name, "/") || strings.Contains("/"+name+"/", "/../") || (path.Clean(name) != "files" && !strings.HasPrefix(name, "files/")) {
			return fmt.Errorf("%s is outside the public files folder", truncate(h.Name))
		}
		found = true
	}
	if !found {
		return errors.New("archive has no files folder")
	}
	return nil
}

// checkRoom keeps an upload from filling the disk every site on this Pod shares. Unpacked data is
// larger than its archive and exists twice for a moment.
func checkRoom(dir string, archives int64) error {
	var fs syscall.Statfs_t
	if err := syscall.Statfs(dir, &fs); err != nil {
		return err
	}
	free := int64(fs.Bavail) * int64(fs.Bsize) //nolint:unconvert // the field types differ by platform
	if free < archives*roomFactor {
		return fmt.Errorf("this server has %d MB of disk free, which is not enough for this upload", free/1024/1024)
	}
	return nil
}

const roomFactor = 5

// download fetches one archive and checks its hash.
func download(ctx context.Context, client *http.Client, t transfer, target string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, t.URL, nil)
	if err != nil {
		return err
	}
	for k, v := range t.Headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return errors.New(redactURL(err.Error()))
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("storage answered HTTP %d", resp.StatusCode)
	}
	out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer out.Close()
	body := io.Reader(resp.Body)
	if t.Bytes > 0 {
		body = io.LimitReader(resp.Body, t.Bytes+1)
	}
	hash := sha256.New()
	if _, err := io.Copy(io.MultiWriter(out, hash), body); err != nil {
		return err
	}
	if hex.EncodeToString(hash.Sum(nil)) != t.SHA256 {
		return errors.New("download does not match its checksum")
	}
	return out.Close()
}
