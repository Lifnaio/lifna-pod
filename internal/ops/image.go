package ops

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// HostArch is the Docker architecture a runner image must be built for. Tests set it.
var HostArch = runtime.GOARCH

var (
	digestSuffix = regexp.MustCompile(`@(sha256:[a-f0-9]{64})$`)
	phpVersion   = regexp.MustCompile(`^(\d+)\.(\d+)\.(\d+)`)
	phpMinor     = regexp.MustCompile(`^\d+\.\d+$`)
	phpPatch     = regexp.MustCompile(`^\d+\.\d+\.\d+$`)
)

// preparedImage is a runner image that is on this Pod and verified, named by Docker's own
// immutable local ID. The ID is the image configuration (or, with the containerd image store,
// the content) digest; it is never compared with the registry manifest digest, which names a
// manifest or a multi-platform index rather than what Docker stores locally.
type preparedImage struct {
	Ref        string
	ID         string
	RepoDigest string
	Platform   string
}

type imageInfo struct {
	ID           string   `json:"Id"`
	RepoTags     []string `json:"RepoTags"`
	RepoDigests  []string `json:"RepoDigests"`
	Os           string   `json:"Os"`
	Architecture string   `json:"Architecture"`
	Config       struct {
		Env []string `json:"Env"`
	} `json:"Config"`
}

// inspectImage returns exists=false only when Docker says the image is not there, so a broken
// daemon is never mistaken for a missing image.
func inspectImage(ctx context.Context, d Docker, ref string) (imageInfo, bool, error) {
	var info imageInfo
	out, err := d.Run(ctx, "image", "inspect", "--format", "{{json .}}", ref)
	if err != nil {
		if isNoSuch(err) || strings.Contains(strings.ToLower(err.Error()), "no such image") {
			return info, false, nil
		}
		return info, false, err
	}
	if err := json.Unmarshal(out, &info); err != nil || info.ID == "" {
		return info, false, fmt.Errorf("docker image inspect %s: unreadable output", ref)
	}
	return info, true, nil
}

// splitDigest turns "repo:tag@sha256:x" into "repo" and "sha256:x". Docker ignores the tag of
// a reference that also has a digest, so the digest is what is pulled and checked.
func splitDigest(ref string) (repo, digest string, ok bool) {
	m := digestSuffix.FindStringSubmatchIndex(ref)
	if m == nil {
		return "", "", false
	}
	name := ref[:m[0]]
	digest = ref[m[2]:m[3]]
	if i := strings.LastIndex(name, ":"); i > strings.LastIndex(name, "/") {
		name = name[:i]
	}
	return name, digest, true
}

// canonicalRepo strips Docker Hub's implied prefixes, so "redis" and "docker.io/library/redis"
// compare equal the way RepoDigests reports them.
func canonicalRepo(repo string) string {
	repo = strings.TrimPrefix(repo, "docker.io/")
	repo = strings.TrimPrefix(repo, "index.docker.io/")
	return strings.TrimPrefix(repo, "library/")
}

func hasRepoDigest(info imageInfo, repo, digest string) bool {
	want := canonicalRepo(repo) + "@" + digest
	for _, rd := range info.RepoDigests {
		if canonicalRepo(rd) == want {
			return true
		}
	}
	return false
}

// prepareImage makes sure image is on this Pod before anything is stopped or removed.
// A digest reference is pulled when missing and must then carry that digest; a tag is always
// pulled, and only allowCachedTag lets a failed pull fall back to the copy the Pod already has.
func prepareImage(ctx context.Context, d Docker, ref string, allowCachedTag bool, r Reporter) (preparedImage, error) {
	img := preparedImage{Ref: ref}
	if repo, digest, pinned := splitDigest(ref); pinned {
		byDigest := repo + "@" + digest
		info, exists, err := inspectImage(ctx, d, byDigest)
		if err != nil {
			return img, err
		}
		if !exists || !hasRepoDigest(info, repo, digest) {
			r.Log("info", "pulling "+byDigest)
			if _, err := d.Run(ctx, "pull", "-q", byDigest); err != nil {
				return img, fmt.Errorf("could not pull %s: %s", byDigest, strings.TrimSpace(truncate(err.Error())))
			}
			if info, exists, err = inspectImage(ctx, d, byDigest); err != nil {
				return img, err
			}
		}
		if !exists || !hasRepoDigest(info, repo, digest) {
			return img, fmt.Errorf("%s is not on this Pod after the pull", byDigest)
		}
		img.RepoDigest = canonicalRepo(repo) + "@" + digest
		// Containers are created from repo@digest, which names exactly this image locally.
		img.Ref = byDigest
		return img, finishImage(&img, info)
	}

	_, pullErr := d.Run(ctx, "pull", "-q", ref)
	info, exists, err := inspectImage(ctx, d, ref)
	if err != nil {
		return img, err
	}
	if pullErr != nil {
		reason := strings.TrimSpace(truncate(pullErr.Error()))
		if !allowCachedTag {
			return img, fmt.Errorf("could not pull %s: %s", ref, reason)
		}
		if !exists {
			return img, fmt.Errorf("could not pull %s and this Pod has no copy of it: %s", ref, reason)
		}
		r.Log("warn", "could not pull "+ref+", using the copy this Pod already has: "+reason)
	}
	if !exists {
		return img, fmt.Errorf("%s is not on this Pod after the pull", ref)
	}
	return img, finishImage(&img, info)
}

func finishImage(img *preparedImage, info imageInfo) error {
	img.ID = info.ID
	img.Platform = info.Os + "/" + info.Architecture
	if info.Os != "linux" || info.Architecture != HostArch {
		return fmt.Errorf("%s is built for %s, not linux/%s", img.Ref, img.Platform, HostArch)
	}
	return nil
}

// probePHP runs php -v in a throwaway container from the verified image: no tenant volume,
// no environment variables, no network, no capabilities, and not the runner's entrypoint.
func probePHP(ctx context.Context, d Docker, img preparedImage, name string) (string, error) {
	defer func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		_, _ = d.Run(cleanup, "rm", "-f", name)
	}()
	out, err := d.Run(ctx, "run", "--rm", "--pull=never", "--name", name,
		"--label", "lifna.role=runner-probe", "--network", "none", "--cap-drop", "ALL",
		"--security-opt", "no-new-privileges", "--pids-limit", "64", "--memory", "256m",
		"--entrypoint", "php", img.Ref, "-r", "echo PHP_VERSION;")
	if err != nil {
		return "", fmt.Errorf("the PHP check in %s failed: %s", img.Ref, strings.TrimSpace(truncate(err.Error())))
	}
	v := strings.TrimSpace(string(out))
	if !phpVersion.MatchString(v) {
		return "", fmt.Errorf("the PHP check in %s printed %q, not a version", img.Ref, truncate(v))
	}
	return v, nil
}

// checkPHP compares a running PHP version with the minor Core expects and the patched minimum.
func checkPHP(got, minor, minimum string) error {
	if minor != "" && got != minor && !strings.HasPrefix(got, minor+".") {
		return fmt.Errorf("the image runs PHP %s, not %s", got, minor)
	}
	if minimum != "" && compareVersions(got, minimum) < 0 {
		return fmt.Errorf("the image runs PHP %s, older than the patched %s", got, minimum)
	}
	return nil
}

func compareVersions(a, b string) int {
	pa, pb := phpVersion.FindStringSubmatch(a), phpVersion.FindStringSubmatch(b)
	if pa == nil || pb == nil {
		return strings.Compare(a, b)
	}
	for i := 1; i <= 3; i++ {
		x, _ := strconv.Atoi(pa[i])
		y, _ := strconv.Atoi(pb[i])
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	return 0
}

var errNoContainer = errors.New("no such container")
