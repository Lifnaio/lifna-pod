package ops

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

var (
	dbIdentifier = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)
	dbPassword   = regexp.MustCompile(`^[A-Za-z0-9]{16,128}$`)
)

// databaseSpec is the site's MariaDB sidecar plus the database and user of one environment.
type databaseSpec struct {
	Site         string `json:"site"`
	Container    string `json:"container"`
	Volume       string `json:"volume"`
	Network      string `json:"network"`
	Image        string `json:"image"`
	RootPassword string `json:"root_password"`
	Database     string `json:"database"`
	User         string `json:"user"`
	Password     string `json:"password"`
	WaitSeconds  int    `json:"wait_seconds"`
}

func (s *databaseSpec) validate() error {
	if !siteSlug.MatchString(s.Site) {
		return errors.New("params.site is not a valid site slug")
	}
	if s.Container != "lifna-"+s.Site+"-db" {
		return fmt.Errorf("params.container must be lifna-%s-db", s.Site)
	}
	if !volumeName.MatchString(s.Volume) || !strings.HasPrefix(s.Volume, "lifna-"+s.Site+"-db-") {
		return fmt.Errorf("params.volume must start with lifna-%s-db-", s.Site)
	}
	if s.Network == "" {
		s.Network = "lifna-" + s.Site + "-net"
	}
	if s.Network != "lifna-"+s.Site+"-net" {
		return fmt.Errorf("params.network must be lifna-%s-net", s.Site)
	}
	if !imageRef.MatchString(s.Image) {
		return errors.New("params.image is not a valid image reference")
	}
	// Letters and digits only, so the SQL below needs no quoting beyond the fixed delimiters.
	if !dbPassword.MatchString(s.RootPassword) || !dbPassword.MatchString(s.Password) {
		return errors.New("params.root_password and params.password must be 16 to 128 letters or digits")
	}
	if !dbIdentifier.MatchString(s.Database) || !dbIdentifier.MatchString(s.User) || len(s.User) > 32 {
		return errors.New("params.database and params.user must be lowercase letters, digits or underscores")
	}
	if s.WaitSeconds <= 0 || s.WaitSeconds > 600 {
		s.WaitSeconds = 120
	}
	return nil
}

// databaseEnsure runs the site's MariaDB on the site's own network, publishing no port, and
// creates the environment's database and user. Passwords reach MariaDB through an env file and
// stdin, never argv.
func databaseEnsure(d Docker) Handler {
	return func(ctx context.Context, raw json.RawMessage, r Reporter) (map[string]any, error) {
		var s databaseSpec
		if err := json.Unmarshal(raw, &s); err != nil {
			return nil, fmt.Errorf("params: %w", err)
		}
		if err := s.validate(); err != nil {
			return nil, err
		}
		labels, exists, err := inspectLabels(ctx, d, s.Container)
		if err != nil {
			return nil, err
		}
		if exists && (labels["lifna.site"] != s.Site || labels["lifna.role"] != "mariadb") {
			return nil, fmt.Errorf("%s exists but is not the MariaDB of site %s", s.Container, s.Site)
		}
		r.Progress("prepare network and volume", 10)
		if err := ensureNetwork(ctx, d, s.Network); err != nil {
			return nil, err
		}
		if exists {
			if _, err := d.Run(ctx, "start", s.Container); err != nil {
				return nil, err
			}
		} else {
			if _, err := d.Run(ctx, "volume", "create", "--label", "lifna.site="+s.Site, s.Volume); err != nil {
				return nil, err
			}
			err := withEnvFile(map[string]string{"MARIADB_ROOT_PASSWORD": s.RootPassword, "MARIADB_AUTO_UPGRADE": "1"}, func(path string) error {
				_, err := d.Run(ctx, "run", "-d", "--name", s.Container, "--restart", "unless-stopped",
					"--network", s.Network, "--env-file", path,
					"--label", "lifna.site="+s.Site, "--label", "lifna.role=mariadb",
					"-v", s.Volume+":/var/lib/mysql", s.Image)
				return err
			})
			if err != nil {
				return nil, fmt.Errorf("starting %s: %w", s.Container, err)
			}
			r.Log("info", "started "+s.Container)
		}

		r.Progress("wait for MariaDB", 40)
		deadline := time.Now().Add(time.Duration(s.WaitSeconds) * time.Second)
		for {
			res, err := d.Exec(ctx, nil, "exec", s.Container, "sh", "-c", `exec mariadb-admin ping -h 127.0.0.1 -uroot -p"$MARIADB_ROOT_PASSWORD" --silent`)
			if err == nil && res.ExitCode == 0 {
				break
			}
			if time.Now().After(deadline) {
				r.Log("error", containerLogs(ctx, d, s.Container))
				return nil, fmt.Errorf("%s did not accept connections in time", s.Container)
			}
			if err := sleep(ctx); err != nil {
				return nil, err
			}
		}

		r.Progress("create database and user", 80)
		sql := fmt.Sprintf("CREATE DATABASE IF NOT EXISTS `%[1]s` CHARACTER SET utf8mb4 COLLATE utf8mb4_general_ci;\n"+
			"CREATE USER IF NOT EXISTS '%[2]s'@'%%' IDENTIFIED BY '%[3]s';\n"+
			"ALTER USER '%[2]s'@'%%' IDENTIFIED BY '%[3]s';\n"+
			"GRANT ALL ON `%[1]s`.* TO '%[2]s'@'%%';\n"+
			"FLUSH PRIVILEGES;\n", s.Database, s.User, s.Password)
		res, err := d.Exec(ctx, []byte(sql), "exec", "-i", s.Container, "sh", "-c", `exec mariadb -h 127.0.0.1 -uroot -p"$MARIADB_ROOT_PASSWORD"`)
		if err != nil {
			return nil, err
		}
		if res.ExitCode != 0 {
			return nil, fmt.Errorf("creating database %s: %s", s.Database, strings.TrimSpace(string(res.Stderr)))
		}
		return map[string]any{"container": s.Container, "database": s.Database, "user": s.User}, nil
	}
}
