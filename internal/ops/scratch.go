package ops

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"time"
)

// scratchDatabase is a throwaway database in the site's own MariaDB, with a user that can reach
// nothing else. Copies are scrubbed and uploads are tried out there, never in the live database.
type scratchDatabase struct {
	d         StreamDocker
	container string
	name      string
	password  string
}

const scratchPrefix = "lifna_scratch_"

// sandboxLine makes the MariaDB client refuse commands such as \! that a dump could use to run
// programs. Clients too old to know it read it as a comment, so the client also runs as nobody.
const sandboxLine = "/*M!999999\\- enable the sandbox mode */ \n"

// scratchClient runs a MariaDB program as nobody, without the root password the container's own
// environment holds. The scratch password arrives in an env file, never on a command line.
func scratchClient(program string) string {
	return `exec env -i PATH="$PATH" MYSQL_PWD="$LIFNA_SCRATCH_PASSWORD" ` + program + ` -h 127.0.0.1 -u"$LIFNA_SCRATCH" "$@"`
}

// quietClient stops newer clients printing a failed statement; "loose" lets older ones ignore it.
const quietClient = "--loose-skip-print-query-on-error"

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// openScratch creates the scratch database and returns it with a function that removes it again.
func openScratch(ctx context.Context, d StreamDocker, site string) (*scratchDatabase, func(), error) {
	container := "lifna-" + site + "-db"
	labels, exists, err := inspectLabels(ctx, d, container)
	if err != nil {
		return nil, nil, err
	}
	if !exists || labels["lifna.site"] != site || labels["lifna.role"] != "mariadb" {
		return nil, nil, fmt.Errorf("%s is not the MariaDB of site %s", container, site)
	}
	suffix, err := randomHex(6)
	if err != nil {
		return nil, nil, err
	}
	password, err := randomHex(24)
	if err != nil {
		return nil, nil, err
	}
	s := &scratchDatabase{d: d, container: container, name: scratchPrefix + suffix, password: password}

	// Jobs run one at a time, so any scratch database still here was left by an agent that died.
	leftovers, err := s.root(ctx, "SELECT CONCAT('DROP DATABASE IF EXISTS `', schema_name, '`; DROP USER IF EXISTS ''', schema_name, '''@''127.0.0.1'';') FROM information_schema.schemata WHERE schema_name LIKE 'lifna\\_scratch\\_%';")
	if err != nil {
		return nil, nil, err
	}
	sql := leftovers + fmt.Sprintf("\nCREATE DATABASE `%[1]s` CHARACTER SET utf8mb4 COLLATE utf8mb4_general_ci;\n"+
		"CREATE USER '%[1]s'@'127.0.0.1' IDENTIFIED BY '%[2]s';\n"+
		"GRANT ALL ON `%[1]s`.* TO '%[1]s'@'127.0.0.1';\n", s.name, password)
	if _, err := s.root(ctx, sql); err != nil {
		return nil, nil, fmt.Errorf("creating a temporary database: %w", err)
	}
	return s, func() {
		// The job may have been cancelled; the copy still has to go.
		clean, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
		defer cancel()
		_, _ = s.root(clean, fmt.Sprintf("DROP DATABASE IF EXISTS `%[1]s`; DROP USER IF EXISTS '%[1]s'@'127.0.0.1';", s.name))
	}, nil
}

func (s *scratchDatabase) root(ctx context.Context, sql string) (string, error) {
	res, err := s.d.Exec(ctx, []byte(sql), "exec", "-i", s.container, "sh", "-c", `exec mariadb -N -B -h 127.0.0.1 -uroot -p"$MARIADB_ROOT_PASSWORD"`)
	if err != nil {
		return "", err
	}
	if res.ExitCode != 0 {
		return "", sqlError(string(res.Stderr))
	}
	return string(res.Stdout), nil
}

var sqlErrorLine = regexp.MustCompile(`(?m)^(?:ERROR \d+ .*|mariadb-dump: .*)$`)

// sqlError keeps only the client's own error. The client can also print the statement that
// failed, which in a dump is rows of people's data, and that must not reach Core's logs.
func sqlError(stderr string) error {
	if line := sqlErrorLine.FindString(stderr); line != "" {
		return errors.New(truncate(line))
	}
	return errors.New("the database client failed without saying why")
}

func (s *scratchDatabase) stream(ctx context.Context, stdin io.Reader, stdout io.Writer, program string, args ...string) error {
	return withEnvFile(map[string]string{"LIFNA_SCRATCH": s.name, "LIFNA_SCRATCH_PASSWORD": s.password}, func(path string) error {
		full := append([]string{"exec", "-i", "-u", "nobody", "--env-file", path, s.container, "sh", "-c", scratchClient(program), "sh"}, args...)
		code, stderr, err := s.d.Stream(ctx, stdin, stdout, full...)
		if err != nil {
			return err
		}
		if code != 0 {
			return sqlError(stderr)
		}
		return nil
	})
}

// load imports a gzipped dump and makes sure it is a Drupal database.
func (s *scratchDatabase) load(ctx context.Context, archive string) error {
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
	if err := s.stream(ctx, io.MultiReader(strings.NewReader(sandboxLine), withoutDefiners(zr)), io.Discard, "mariadb", quietClient, s.name); err != nil {
		return err
	}
	tables, err := s.query(ctx, "SHOW TABLES;")
	if err != nil {
		return err
	}
	for _, table := range strings.Split(tables, "\n") {
		if table == "users_field_data" {
			return nil
		}
	}
	return errors.New("it has no users_field_data table, so it is not a Drupal database without a table prefix")
}

func (s *scratchDatabase) query(ctx context.Context, sql string) (string, error) {
	var out bytes.Buffer
	err := s.stream(ctx, strings.NewReader(sandboxLine+sql), &out, "mariadb", quietClient, "-N", "-B", s.name)
	return strings.TrimSpace(out.String()), err
}

type scrubRule struct {
	Name string `json:"name"`
	SQL  string `json:"sql"`
}

var ruleName = regexp.MustCompile(`^[A-Za-z0-9_ .-]{1,100}$`)

// disposableTables hold no content, only working data that can repeat personal data: cached
// entities, sessions, logs, half-filled forms, addresses that failed to log in.
const disposableTables = "SELECT table_name FROM information_schema.tables WHERE table_schema = DATABASE() AND table_type = 'BASE TABLE' AND " +
	"(table_name LIKE 'cache\\_%' OR table_name IN ('sessions', 'watchdog', 'flood', 'batch', 'queue', 'semaphore', 'key_value_expire'));"

var tableName = regexp.MustCompile(`^[A-Za-z0-9_$]{1,64}$`)

// scrub removes personal data. A rule may only fail because its table doesn't exist, which means
// the module isn't installed. Any other failure stops the copy, so nothing unscrubbed gets out.
func (s *scratchDatabase) scrub(ctx context.Context, rules []scrubRule) (applied, skipped []string, err error) {
	tables, err := s.query(ctx, disposableTables)
	if err != nil {
		return nil, nil, err
	}
	var empty strings.Builder
	for _, table := range strings.Fields(tables) {
		if !tableName.MatchString(table) {
			return nil, nil, fmt.Errorf("the table %q has an unexpected name", table)
		}
		empty.WriteString("TRUNCATE TABLE `" + table + "`;\n")
	}
	if empty.Len() > 0 {
		if _, err := s.query(ctx, empty.String()); err != nil {
			return nil, nil, fmt.Errorf("emptying caches and logs: %w", err)
		}
	}
	applied, skipped = []string{}, []string{}
	for _, rule := range rules {
		_, err := s.query(ctx, rule.SQL+";")
		switch {
		case err == nil:
			applied = append(applied, rule.Name)
		case strings.HasPrefix(err.Error(), "ERROR 1146 "):
			skipped = append(skipped, rule.Name)
		default:
			return nil, nil, fmt.Errorf("the rule %q failed: %w", rule.Name, err)
		}
	}
	return applied, skipped, nil
}

// dump writes the scratch database to path as a gzipped dump.
func (s *scratchDatabase) dump(ctx context.Context, path string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	zw := gzip.NewWriter(f)
	if err := s.stream(ctx, nil, zw, "mariadb-dump", "--single-transaction", "--no-tablespaces", s.name); err != nil {
		return err
	}
	if err := zw.Close(); err != nil {
		return err
	}
	return f.Sync()
}

var definer = regexp.MustCompile("DEFINER=`[^`]*`@`[^`]*`")

// withoutDefiners drops the owner of each trigger and view. It names a database user of the
// place the dump came from, and creating objects for another user needs rights a site doesn't have.
// mysqldump writes owners only on lines that start with a version comment, never on data lines.
func withoutDefiners(r io.Reader) io.Reader {
	pr, pw := io.Pipe()
	go func() {
		in := bufio.NewReaderSize(r, 64*1024)
		start := true
		for {
			if start {
				if head, _ := in.Peek(5); string(head) == "/*!50" {
					line, err := in.ReadBytes('\n')
					if _, werr := pw.Write(definer.ReplaceAll(line, nil)); werr != nil {
						return
					}
					if err != nil {
						_ = pw.CloseWithError(err)
						return
					}
					continue
				}
			}
			part, err := in.ReadSlice('\n')
			start = err == nil
			if _, werr := pw.Write(part); werr != nil {
				return
			}
			if err != nil && !errors.Is(err, bufio.ErrBufferFull) {
				_ = pw.CloseWithError(err)
				return
			}
		}
	}()
	return pr
}
