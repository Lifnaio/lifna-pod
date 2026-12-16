package ops

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

// MirrorPath is where an environment's bare git mirror is mounted, read-only in the tenant
// container and writable only in the short-lived fetch container.
const MirrorPath = "/var/lib/lifna-git"

var (
	gitBranch = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,199}$`)
	gitToken  = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,512}$`)
)

// gitSpec tells environment.ensure to clone the site from its mirror on first boot.
type gitSpec struct {
	MirrorVolume string `json:"mirror_volume"`
	URL          string `json:"url"`
	Branch       string `json:"branch"`
}

func validMirrorVolume(volume, site string) bool {
	return volumeName.MatchString(volume) && strings.HasPrefix(volume, "lifna-"+site+"-") && strings.HasSuffix(volume, "-git")
}

// validRemote accepts plain https URLs without credentials, so a job can't point git at a
// local path, another protocol or a URL that carries its own password.
func validRemote(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || strings.ContainsAny(raw, " \r\n\x00") {
		return nil, errors.New("the git URL must be a plain https URL without credentials")
	}
	return u, nil
}

func validBranch(b string) bool {
	return gitBranch.MatchString(b) && !strings.Contains(b, "..") && !strings.HasSuffix(b, ".lock") && !strings.HasSuffix(b, "/")
}

func (g *gitSpec) validate(site string) error {
	if !validMirrorVolume(g.MirrorVolume, site) {
		return fmt.Errorf("params.git.mirror_volume must be lifna-%s-…-git", site)
	}
	if _, err := validRemote(g.URL); err != nil {
		return err
	}
	if !validBranch(g.Branch) {
		return errors.New("params.git.branch is not a valid branch name")
	}
	return nil
}

// gitFetch fetches a repository into the environment's bare mirror volume. The credential is
// used only by a throwaway container that mounts the mirror and nothing else, travels in an env
// file rather than argv, and is never written into the mirror's config.
func gitFetch(d Docker) Handler {
	return func(ctx context.Context, raw json.RawMessage, r Reporter) (map[string]any, error) {
		var p struct {
			Site   string `json:"site"`
			Volume string `json:"volume"`
			Image  string `json:"image"`
			URL    string `json:"url"`
			Token  string `json:"token"`
		}
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, fmt.Errorf("params: %w", err)
		}
		if !siteSlug.MatchString(p.Site) {
			return nil, errors.New("params.site is not a valid site slug")
		}
		if !validMirrorVolume(p.Volume, p.Site) {
			return nil, fmt.Errorf("params.volume must be lifna-%s-…-git", p.Site)
		}
		if !imageRef.MatchString(p.Image) {
			return nil, errors.New("params.image is not a valid image reference")
		}
		remote, err := validRemote(p.URL)
		if err != nil {
			return nil, err
		}
		if p.Token != "" && !gitToken.MatchString(p.Token) {
			return nil, errors.New("params.token is not a valid token")
		}

		r.Progress("prepare mirror", 10)
		if err := ensureMirror(ctx, d, p.Site, p.Volume, p.Image); err != nil {
			return nil, err
		}

		vars := gitAuthVars(remote, p.Token)
		r.Progress("fetch", 30)
		var res ExecResult
		err = withEnvFile(vars, func(path string) error {
			var err error
			res, err = d.Exec(ctx, nil, "run", "--rm", "-u", "www-data", "--env-file", path,
				"-v", p.Volume+":"+MirrorPath, "--entrypoint", "git", p.Image,
				"-c", "core.hooksPath=/dev/null", "-C", MirrorPath,
				"fetch", "--prune", p.URL, "+refs/heads/*:refs/heads/*", "+refs/tags/*:refs/tags/*")
			return err
		})
		output := redact(string(res.Stdout)+string(res.Stderr), p.Token)
		if err != nil {
			return nil, fmt.Errorf("fetching %s: %s", p.URL, redact(err.Error(), p.Token))
		}
		if res.ExitCode != 0 {
			return nil, fmt.Errorf("fetching %s failed: %s", p.URL, strings.TrimSpace(truncate(output)))
		}
		return map[string]any{"fetched": true, "output": truncate(output)}, nil
	}
}

func ensureMirror(ctx context.Context, d Docker, site, volume, image string) error {
	if _, err := d.Run(ctx, "volume", "create", "--label", "lifna.site="+site, "--label", "lifna.role=git-mirror", volume); err != nil {
		return err
	}
	if _, err := d.Run(ctx, "run", "--rm", "-u", "root", "-v", volume+":"+MirrorPath, "--entrypoint", "sh", image,
		"-c", "test -f "+MirrorPath+"/HEAD || git init --bare -q "+MirrorPath+"; chown -R www-data:www-data "+MirrorPath); err != nil {
		return fmt.Errorf("preparing the mirror: %w", err)
	}
	return nil
}

// gitAuthVars carries the credential as git config in the environment, so it never reaches argv
// or the repository's own config.
func gitAuthVars(remote *url.URL, token string) map[string]string {
	vars := map[string]string{"GIT_TERMINAL_PROMPT": "0", "HOME": "/tmp"}
	if token != "" {
		vars["GIT_CONFIG_COUNT"] = "1"
		vars["GIT_CONFIG_KEY_0"] = "http." + remote.Scheme + "://" + remote.Host + "/.extraHeader"
		vars["GIT_CONFIG_VALUE_0"] = "Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte("x-access-token:"+token))
	}
	return vars
}

var gitSHA = regexp.MustCompile(`^[0-9a-f]{40}$`)

// validSourceRef accepts a branch, a fully qualified branch or tag ref, HEAD or a commit SHA.
func validSourceRef(ref string) bool {
	if ref == "HEAD" || gitSHA.MatchString(ref) {
		return true
	}
	for _, prefix := range []string{"refs/heads/", "refs/tags/"} {
		if strings.HasPrefix(ref, prefix) {
			return validBranch(strings.TrimPrefix(ref, prefix))
		}
	}
	return !strings.HasPrefix(ref, "refs/") && validBranch(ref)
}

// gitPush publishes a branch from an environment's checkout. The checkout is mounted read-only
// into a container that runs only the mirror's own git, so the site's hooks and config can't run
// while the credential is present; the push itself goes from the mirror, as fetches do.
func gitPush(d Docker) Handler {
	return func(ctx context.Context, raw json.RawMessage, r Reporter) (map[string]any, error) {
		var p struct {
			Site        string `json:"site"`
			Volume      string `json:"volume"`
			Mirror      string `json:"mirror"`
			Image       string `json:"image"`
			URL         string `json:"url"`
			Token       string `json:"token"`
			Source      string `json:"source"`
			Destination string `json:"destination"`
		}
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, fmt.Errorf("params: %w", err)
		}
		if !siteSlug.MatchString(p.Site) {
			return nil, errors.New("params.site is not a valid site slug")
		}
		if !volumeName.MatchString(p.Volume) || !strings.HasPrefix(p.Volume, "lifna-"+p.Site+"-") || !strings.HasSuffix(p.Volume, "-data") {
			return nil, fmt.Errorf("params.volume must be lifna-%s-…-data", p.Site)
		}
		if !validMirrorVolume(p.Mirror, p.Site) {
			return nil, fmt.Errorf("params.mirror must be lifna-%s-…-git", p.Site)
		}
		if !imageRef.MatchString(p.Image) {
			return nil, errors.New("params.image is not a valid image reference")
		}
		remote, err := validRemote(p.URL)
		if err != nil {
			return nil, err
		}
		if !gitToken.MatchString(p.Token) {
			return nil, errors.New("params.token is required to push")
		}
		if !validSourceRef(p.Source) {
			return nil, errors.New("params.source is not a valid ref")
		}
		if !validBranch(p.Destination) {
			return nil, errors.New("params.destination is not a valid branch name")
		}
		source := p.Source
		if source != "HEAD" && !gitSHA.MatchString(source) && !strings.HasPrefix(source, "refs/") {
			source = "refs/heads/" + source
		}
		stage := "refs/lifna-push/" + p.Destination

		r.Progress("prepare mirror", 10)
		if err := ensureMirror(ctx, d, p.Site, p.Mirror, p.Image); err != nil {
			return nil, err
		}
		helper := []string{"run", "--rm", "-u", "www-data", "-e", "HOME=/tmp"}
		mirrorGit := func(extra []string, args ...string) (ExecResult, error) {
			full := append(append(append([]string{}, helper...), extra...),
				"-v", p.Mirror+":"+MirrorPath, "--entrypoint", "git", p.Image, "-c", "core.hooksPath=/dev/null", "-C", MirrorPath)
			return d.Exec(ctx, nil, append(full, args...)...)
		}

		r.Progress("collect commits", 30)
		res, err := mirrorGit([]string{"-v", p.Volume + ":/var/www/html:ro"},
			"-c", "safe.directory=*", "fetch", "--no-tags", "/var/www/html", "+"+source+":"+stage)
		if err != nil {
			return nil, err
		}
		if res.ExitCode != 0 {
			return nil, fmt.Errorf("reading %s from the checkout failed: %s", p.Source, strings.TrimSpace(truncate(string(res.Stderr))))
		}

		r.Progress("push", 60)
		err = withEnvFile(gitAuthVars(remote, p.Token), func(path string) error {
			var err error
			res, err = mirrorGit([]string{"--env-file", path}, "push", p.URL, stage+":refs/heads/"+p.Destination)
			return err
		})
		output := redact(string(res.Stdout)+string(res.Stderr), p.Token)
		if err != nil {
			return nil, fmt.Errorf("pushing to %s: %s", p.URL, redact(err.Error(), p.Token))
		}
		if res.ExitCode != 0 {
			return nil, fmt.Errorf("pushing to %s failed: %s", p.URL, strings.TrimSpace(truncate(output)))
		}
		if res, err := mirrorGit(nil, "update-ref", "refs/heads/"+p.Destination, stage); err != nil || res.ExitCode != 0 {
			r.Log("warn", "pushed, but the mirror's copy of "+p.Destination+" was not updated; the next fetch corrects it")
		}
		return map[string]any{"pushed": true, "output": truncate(output)}, nil
	}
}

func redact(s, secret string) string {
	if secret == "" {
		return s
	}
	return strings.ReplaceAll(s, secret, "[REDACTED]")
}
