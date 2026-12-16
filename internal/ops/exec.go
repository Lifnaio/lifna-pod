package ops

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"
)

const (
	maxExecArgs   = 200
	maxExecArg    = 8000
	maxExecStdin  = 4 << 20
	maxExecStdout = 2 << 20
)

var execEnvKey = regexp.MustCompile(`^[A-Z_][A-Z0-9_]{0,63}$`)

// environmentExec runs one command in an environment's own container, as www-data in the
// checkout, the same way Core runs Composer, git and deploy commands on a host it manages
// itself. The container is the boundary: the command gets nothing the site doesn't already
// have, and no Lifna credential is ever passed in.
func environmentExec(d Docker) Handler {
	return func(ctx context.Context, raw json.RawMessage, r Reporter) (map[string]any, error) {
		var p struct {
			Site      string            `json:"site"`
			Container string            `json:"container"`
			Argv      []string          `json:"argv"`
			Env       map[string]string `json:"env"`
			Stdin     *string           `json:"stdin"`
		}
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, fmt.Errorf("params: %w", err)
		}
		if !siteSlug.MatchString(p.Site) || !containerName.MatchString(p.Container) || !strings.HasPrefix(p.Container, "lifna-"+p.Site+"-") {
			return nil, errors.New("params.site and params.container must name a Lifna environment")
		}
		if len(p.Argv) == 0 || len(p.Argv) > maxExecArgs {
			return nil, fmt.Errorf("params.argv must have 1 to %d items", maxExecArgs)
		}
		for _, a := range p.Argv {
			if len(a) > maxExecArg || strings.ContainsRune(a, 0) {
				return nil, fmt.Errorf("params.argv items must be at most %d bytes without NUL", maxExecArg)
			}
		}
		if p.Argv[0] == "" || strings.HasPrefix(p.Argv[0], "-") {
			return nil, errors.New("params.argv[0] must be a program")
		}
		if len(p.Env) > 20 {
			return nil, errors.New("params.env takes at most 20 variables")
		}
		for k, v := range p.Env {
			if !execEnvKey.MatchString(k) || strings.ContainsAny(v, "\r\n\x00") || len(v) > 4000 {
				return nil, fmt.Errorf("params.env has an invalid variable %q", k)
			}
		}
		var stdin []byte
		if p.Stdin != nil {
			if len(*p.Stdin) > maxExecStdin {
				return nil, errors.New("params.stdin is too large")
			}
			stdin = []byte(*p.Stdin)
		}
		exists, err := ownedBy(ctx, d, p.Container, p.Site)
		if err != nil {
			return nil, err
		}
		if !exists {
			return nil, fmt.Errorf("%s does not exist on this Pod", p.Container)
		}

		vars := map[string]string{"HOME": "/tmp"}
		for k, v := range p.Env {
			vars[k] = v
		}
		r.Progress(p.Argv[0], 10)
		var res ExecResult
		err = withEnvFile(vars, func(path string) error {
			args := []string{"exec"}
			if stdin != nil {
				args = append(args, "-i")
			}
			args = append(args, "-u", "www-data", "-w", "/var/www/html", "--env-file", path, p.Container)
			var err error
			res, err = d.Exec(ctx, stdin, append(args, p.Argv...)...)
			return err
		})
		if err != nil {
			return nil, err
		}
		stdout := string(res.Stdout)
		truncated := false
		if len(stdout) > maxExecStdout {
			stdout, truncated = stdout[:maxExecStdout], true
		}
		return map[string]any{
			"exit_code":        res.ExitCode,
			"stdout":           validUTF8(stdout),
			"stderr":           validUTF8(truncate(string(res.Stderr))),
			"stdout_truncated": truncated,
		}, nil
	}
}

// validUTF8 keeps the result JSON-safe when a command prints binary.
func validUTF8(s string) string {
	if utf8.ValidString(s) {
		return s
	}
	return strings.ToValidUTF8(s, "�")
}
