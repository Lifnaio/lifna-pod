package ops

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// ResourcesCapability is advertised so Core only shares a server's memory with databases and caches
// on a Pod that can also take it back.
const ResourcesCapability = "site.resources@1"

const (
	// Read by MariaDB at start, so the size survives a restart of the container or the server.
	mariadbSizeFile = "/etc/mysql/conf.d/zz-lifna-size.cnf"
	cacheSizeFile   = "/etc/lifna-cache.conf"
	// Only keys with an expiry are dropped. The Drupal Redis module gives every cache entry one, and its cache tag
	// counters and any queue kept here have none, so a full cache never loses either.
	cachePolicy = "volatile-lfu"
)

// BufferPoolTimeout is how long MariaDB has to move to a new size while it serves. Tests shorten it.
var BufferPoolTimeout = 60 * time.Second

type databaseSize struct {
	Container    string `json:"container"`
	BufferPoolMB int    `json:"buffer_pool_mb"`
	CPUShares    int    `json:"cpu_shares"`
}

type cacheSize struct {
	Container   string `json:"container"`
	MaxMemoryMB int    `json:"max_memory_mb"`
}

type resourcesSpec struct {
	Site     string        `json:"site"`
	Database *databaseSize `json:"database"`
	Cache    *cacheSize    `json:"cache"`
}

func (s *resourcesSpec) validate() error {
	if !siteSlug.MatchString(s.Site) {
		return errors.New("params.site is not a valid site slug")
	}
	if s.Database == nil && s.Cache == nil {
		return errors.New("params needs a database or a cache")
	}
	if db := s.Database; db != nil {
		if db.Container != "lifna-"+s.Site+"-db" {
			return fmt.Errorf("params.database.container must be lifna-%s-db", s.Site)
		}
		if db.BufferPoolMB < 128 || db.BufferPoolMB > 1<<20 {
			return errors.New("params.database.buffer_pool_mb must be between 128 and 1048576")
		}
		if db.CPUShares < 128 || db.CPUShares > 8192 {
			return errors.New("params.database.cpu_shares must be between 128 and 8192")
		}
	}
	if c := s.Cache; c != nil {
		if c.Container != "lifna-"+s.Site+"-redis" {
			return fmt.Errorf("params.cache.container must be lifna-%s-redis", s.Site)
		}
		if err := validCacheSize(c.MaxMemoryMB); err != nil {
			return fmt.Errorf("params.cache.max_memory_mb %w", err)
		}
	}
	return nil
}

func validCacheSize(mb int) error {
	if mb < 64 || mb > 1<<20 {
		return errors.New("must be between 64 and 1048576")
	}
	return nil
}

// siteResources sets how much memory a site's database and cache may use and how much CPU the
// database gets when the server is busy, all in place: nothing restarts.
func siteResources(d Docker) Handler {
	return func(ctx context.Context, raw json.RawMessage, r Reporter) (map[string]any, error) {
		var s resourcesSpec
		if err := json.Unmarshal(raw, &s); err != nil {
			return nil, fmt.Errorf("params: %w", err)
		}
		if err := s.validate(); err != nil {
			return nil, err
		}
		result := map[string]any{}
		if s.Database != nil {
			running, err := runningFor(ctx, d, s.Database.Container, s.Site)
			if err != nil {
				return nil, err
			}
			result["database_running"] = running
			if running {
				r.Progress("size the database", 20)
				if err := sizeDatabase(ctx, d, s.Database, r); err != nil {
					return nil, err
				}
			}
		}
		if s.Cache != nil {
			running, err := runningFor(ctx, d, s.Cache.Container, s.Site)
			if err != nil {
				return nil, err
			}
			result["cache_running"] = running
			if running {
				r.Progress("size the cache", 80)
				if err := sizeCache(ctx, d, s.Cache); err != nil {
					return nil, err
				}
			}
		}
		return result, nil
	}
}

func runningFor(ctx context.Context, d Docker, name, site string) (bool, error) {
	exists, err := ownedBy(ctx, d, name, site)
	if err != nil || !exists {
		return false, err
	}
	out, err := d.Run(ctx, "inspect", "--format", "{{.State.Running}}", name)
	if err != nil {
		return false, err
	}
	return strings.HasPrefix(strings.TrimSpace(string(out)), "true"), nil
}

func sizeDatabase(ctx context.Context, d Docker, db *databaseSize, r Reporter) error {
	if _, err := d.Run(ctx, "update", "--cpu-shares", strconv.Itoa(db.CPUShares), db.Container); err != nil {
		return err
	}
	if err := writeInto(ctx, d, db.Container, mariadbSizeFile, fmt.Sprintf("[mariadbd]\ninnodb_buffer_pool_size=%dM\n", db.BufferPoolMB)); err != nil {
		return err
	}
	want := int64(db.BufferPoolMB) << 20
	if _, err := queryNumber(ctx, d, db.Container, fmt.Sprintf("SET GLOBAL innodb_buffer_pool_size=%d; SELECT @@GLOBAL.innodb_buffer_pool_size;", want)); err != nil {
		return err
	}
	// MariaDB resizes in the background, and gives memory back only as it frees pages.
	deadline := time.Now().Add(BufferPoolTimeout)
	for {
		size, err := queryNumber(ctx, d, db.Container, "SELECT @@GLOBAL.innodb_buffer_pool_size;")
		if err != nil {
			return err
		}
		if size == want {
			return nil
		}
		if time.Now().After(deadline) {
			if size < want {
				r.Log("warn", fmt.Sprintf("%s stayed at %d MB; it takes %d MB when it next restarts", db.Container, size>>20, db.BufferPoolMB))
				return nil
			}
			return fmt.Errorf("%s still holds %d MB and has not come down to %d MB", db.Container, size>>20, db.BufferPoolMB)
		}
		if err := sleep(ctx); err != nil {
			return err
		}
	}
}

func queryNumber(ctx context.Context, d Docker, container, sql string) (int64, error) {
	res, err := d.Exec(ctx, []byte(sql), "exec", "-i", container, "sh", "-c", `exec mariadb -h 127.0.0.1 -uroot -p"$MARIADB_ROOT_PASSWORD" -N -B`)
	if err != nil {
		return 0, err
	}
	if res.ExitCode != 0 {
		return 0, fmt.Errorf("sizing %s: %s", container, strings.TrimSpace(string(res.Stderr)))
	}
	n, err := strconv.ParseInt(strings.TrimSpace(string(res.Stdout)), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("sizing %s: unexpected answer %q", container, truncate(string(res.Stdout)))
	}
	return n, nil
}

func cacheConf(mb int) string {
	return fmt.Sprintf("maxmemory %dmb\nmaxmemory-policy %s\n", mb, cachePolicy)
}

func sizeCache(ctx context.Context, d Docker, c *cacheSize) error {
	if err := writeInto(ctx, d, c.Container, cacheSizeFile, cacheConf(c.MaxMemoryMB)); err != nil {
		return err
	}
	script := fmt.Sprintf(`REDISCLI_AUTH="$LIFNA_REDIS_PASSWORD" "$(command -v valkey-cli || command -v redis-cli)" CONFIG SET maxmemory-policy %s maxmemory %dmb`, cachePolicy, c.MaxMemoryMB)
	res, err := d.Exec(ctx, nil, "exec", c.Container, "sh", "-c", script)
	if err != nil {
		return err
	}
	// The client exits 0 even when the server refuses, so the answer decides.
	if out := strings.TrimSpace(string(res.Stdout)); res.ExitCode != 0 || out != "OK" {
		return fmt.Errorf("sizing %s: %s", c.Container, truncate(out+" "+strings.TrimSpace(string(res.Stderr))))
	}
	return nil
}

// writeInto replaces a file as root in one step. MariaDB ignores a config file others can write to.
func writeInto(ctx context.Context, d Docker, container, path, contents string) error {
	res, err := d.Exec(ctx, []byte(contents), "exec", "-i", "-u", "0", container, "sh", "-c", `umask 022 && cat > "$1.new" && mv "$1.new" "$1"`, "sh", path)
	if err != nil {
		return err
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("writing %s in %s: %s", path, container, strings.TrimSpace(string(res.Stderr)))
	}
	return nil
}
