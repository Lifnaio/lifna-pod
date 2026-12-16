package ops

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

// The one MariaDB a database Pod runs for the web Pods next to it. It is published only on the
// Pod's private address, and each environment's user may only connect from its web Pod's address.
const (
	dbHostContainer = "lifna-dbhost"
	dbHostVolume    = "lifna-dbhost-data"
)

// HostAddrs lists the host's own addresses, so a database is never published on an address the
// Pod doesn't have. Tests replace it.
var HostAddrs = net.InterfaceAddrs

type databaseHostSpec struct {
	BindIP       string `json:"bind_ip"`
	Image        string `json:"image"`
	RootPassword string `json:"root_password"`
	Database     string `json:"database"`
	User         string `json:"user"`
	Password     string `json:"password"`
	ClientIP     string `json:"client_ip"`
	WaitSeconds  int    `json:"wait_seconds"`
}

func privateIPv4(s string) bool {
	ip := net.ParseIP(s)
	return ip != nil && ip.To4() != nil && ip.IsPrivate()
}

func validateDatabaseAccount(database, user, password, clientIP string) error {
	if !dbIdentifier.MatchString(database) || !dbIdentifier.MatchString(user) || len(user) > 32 {
		return errors.New("params.database and params.user must be lowercase letters, digits or underscores")
	}
	if password != "" && !dbPassword.MatchString(password) {
		return errors.New("params.password must be 16 to 128 letters or digits")
	}
	if !privateIPv4(clientIP) {
		return errors.New("params.client_ip must be a private IPv4 address")
	}
	return nil
}

func (s *databaseHostSpec) validate() error {
	if !privateIPv4(s.BindIP) {
		return errors.New("params.bind_ip must be a private IPv4 address")
	}
	if !imageRef.MatchString(s.Image) {
		return errors.New("params.image is not a valid image reference")
	}
	if !dbPassword.MatchString(s.RootPassword) || !dbPassword.MatchString(s.Password) {
		return errors.New("params.root_password and params.password must be 16 to 128 letters or digits")
	}
	if err := validateDatabaseAccount(s.Database, s.User, s.Password, s.ClientIP); err != nil {
		return err
	}
	if s.WaitSeconds <= 0 || s.WaitSeconds > 600 {
		s.WaitSeconds = 120
	}
	return nil
}

func hostHasAddress(ip string) (bool, error) {
	addrs, err := HostAddrs()
	if err != nil {
		return false, err
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.String() == ip {
			return true, nil
		}
	}
	return false, nil
}

// databaseHost runs the Pod's shared MariaDB on its private address and creates one environment's
// database, with a user that can only connect from that environment's web Pod.
func databaseHost(d Docker) Handler {
	return func(ctx context.Context, raw json.RawMessage, r Reporter) (map[string]any, error) {
		var s databaseHostSpec
		if err := json.Unmarshal(raw, &s); err != nil {
			return nil, fmt.Errorf("params: %w", err)
		}
		if err := s.validate(); err != nil {
			return nil, err
		}
		if ok, err := hostHasAddress(s.BindIP); err != nil || !ok {
			return nil, fmt.Errorf("%s is not an address of this server", s.BindIP)
		}
		labels, exists, err := inspectLabels(ctx, d, dbHostContainer)
		if err != nil {
			return nil, err
		}
		if exists && labels["lifna.role"] != "dbhost" {
			return nil, fmt.Errorf("%s exists but is not Lifna's database host", dbHostContainer)
		}
		// Moving the published address would need a new container; refuse rather than guess.
		if exists && labels["lifna.bind"] != s.BindIP {
			return nil, fmt.Errorf("%s listens on %s, not %s", dbHostContainer, labels["lifna.bind"], s.BindIP)
		}

		if exists {
			if _, err := d.Run(ctx, "start", dbHostContainer); err != nil {
				return nil, err
			}
		} else {
			r.Progress("start the database host", 10)
			if _, err := d.Run(ctx, "volume", "create", "--label", "lifna.role=dbhost", dbHostVolume); err != nil {
				return nil, err
			}
			err := withEnvFile(map[string]string{"MARIADB_ROOT_PASSWORD": s.RootPassword, "MARIADB_AUTO_UPGRADE": "1"}, func(path string) error {
				_, err := d.Run(ctx, "run", "-d", "--name", dbHostContainer, "--restart", "unless-stopped",
					"-p", s.BindIP+":3306:3306", "--env-file", path,
					"--label", "lifna.role=dbhost", "--label", "lifna.bind="+s.BindIP,
					"-v", dbHostVolume+":/var/lib/mysql", s.Image)
				return err
			})
			if err != nil {
				return nil, fmt.Errorf("starting %s: %w", dbHostContainer, err)
			}
			r.Log("info", "started "+dbHostContainer+" on "+s.BindIP)
		}

		r.Progress("wait for MariaDB", 40)
		deadline := time.Now().Add(time.Duration(s.WaitSeconds) * time.Second)
		for {
			res, err := d.Exec(ctx, nil, "exec", dbHostContainer, "sh", "-c", `exec mariadb-admin ping -h 127.0.0.1 -uroot -p"$MARIADB_ROOT_PASSWORD" --silent`)
			if err == nil && res.ExitCode == 0 {
				break
			}
			if time.Now().After(deadline) {
				r.Log("error", containerLogs(ctx, d, dbHostContainer))
				return nil, fmt.Errorf("%s did not accept connections in time", dbHostContainer)
			}
			if err := sleep(ctx); err != nil {
				return nil, err
			}
		}

		r.Progress("create database and user", 80)
		sql := fmt.Sprintf("CREATE DATABASE IF NOT EXISTS `%[1]s` CHARACTER SET utf8mb4 COLLATE utf8mb4_general_ci;\n"+
			"CREATE USER IF NOT EXISTS '%[2]s'@'%[4]s' IDENTIFIED BY '%[3]s';\n"+
			"ALTER USER '%[2]s'@'%[4]s' IDENTIFIED BY '%[3]s';\n"+
			"GRANT ALL ON `%[1]s`.* TO '%[2]s'@'%[4]s';\n"+
			"FLUSH PRIVILEGES;\n", s.Database, s.User, s.Password, s.ClientIP)
		if err := runRootSQL(ctx, d, sql); err != nil {
			return nil, fmt.Errorf("creating database %s: %w", s.Database, err)
		}
		return map[string]any{"container": dbHostContainer, "host": s.BindIP, "port": 3306, "database": s.Database, "user": s.User}, nil
	}
}

type databaseRemoveSpec struct {
	Database string `json:"database"`
	User     string `json:"user"`
	ClientIP string `json:"client_ip"`
}

// databaseRemove drops one environment's database and user from the database host.
func databaseRemove(d Docker) Handler {
	return func(ctx context.Context, raw json.RawMessage, r Reporter) (map[string]any, error) {
		var s databaseRemoveSpec
		if err := json.Unmarshal(raw, &s); err != nil {
			return nil, fmt.Errorf("params: %w", err)
		}
		if err := validateDatabaseAccount(s.Database, s.User, "", s.ClientIP); err != nil {
			return nil, err
		}
		labels, exists, err := inspectLabels(ctx, d, dbHostContainer)
		if err != nil {
			return nil, err
		}
		if !exists {
			return map[string]any{"removed": false}, nil
		}
		if labels["lifna.role"] != "dbhost" {
			return nil, fmt.Errorf("%s exists but is not Lifna's database host", dbHostContainer)
		}
		sql := fmt.Sprintf("DROP DATABASE IF EXISTS `%[1]s`;\nDROP USER IF EXISTS '%[2]s'@'%[3]s';\nFLUSH PRIVILEGES;\n", s.Database, s.User, s.ClientIP)
		if err := runRootSQL(ctx, d, sql); err != nil {
			return nil, fmt.Errorf("removing database %s: %w", s.Database, err)
		}
		r.Log("info", "removed database "+s.Database)
		return map[string]any{"removed": true}, nil
	}
}

func runRootSQL(ctx context.Context, d Docker, sql string) error {
	res, err := d.Exec(ctx, []byte(sql), "exec", "-i", dbHostContainer, "sh", "-c", `exec mariadb -h 127.0.0.1 -uroot -p"$MARIADB_ROOT_PASSWORD"`)
	if err != nil {
		return err
	}
	if res.ExitCode != 0 {
		return errors.New(strings.TrimSpace(string(res.Stderr)))
	}
	return nil
}
