# Releasing the Pod agent

Servers upgrade themselves to the latest release, so a release here changes production. Merging to `main` does not. Only the release managers, GitHub users `c-archer` and `chris-archer-whisky`, can publish one. Each release then waits for `c-archer` to approve it.

## Make a release

1. Open [Draft a new release](https://github.com/lifnaio/lifna-pod/releases/new), signed in as `c-archer` or `chris-archer-whisky`. Any other account is refused.
2. Type a new tag, such as `v0.4.0`, with `main` as the target.
3. Press **Generate release notes**. Say at the top if Lifna Core must be updated before or after the servers.
4. Press **Publish release**. The **Release** workflow marks it as a pre-release straight away, so servers ignore it. It then checks that the tag is on `main` and that CI passed there for that commit, and builds the binaries.
5. Open the run under Actions, signed in as `c-archer`, press **Review deployments** and approve `production`. The workflow adds the binaries and makes it the latest release. Servers pick it up by themselves, usually within 15 minutes.

Between publishing and the first step of the workflow, the release can show as the latest for a few seconds. Lifna Core doesn't upgrade a server to a release without `checksums.txt`, which is only added after approval.

Pushing a tag without publishing a release does nothing.

If you reject the deployment, or a check fails, the release stays a pre-release without binaries. Delete it and its tag, or fix the cause and re-run the workflow.

## Take a bad release back

A server never moves to an older agent. It puts its previous agent back by itself if the new one can't check in. For any other problem, release a fix as the next version. To stop servers that haven't upgraded yet, mark the release as a pre-release.

## Settings this relies on

The workflow can't enforce these by itself. Until the first two are set, a release by either account ships without waiting for approval.

1. **Settings › Environments › New environment**, named `production`:
   - Required reviewers: `c-archer` only. Leave **Prevent self-review** off, so `c-archer` can also approve a release they published. Coding agents work through `chris-archer-whisky`, so making it a reviewer would let an agent approve its own release.
   - Untick **Allow administrators to bypass configured protection rules**.
   - Deployment branches and tags: **Selected branches and tags**, with one *tag* rule, `v*`.
2. **Settings › Rules › Rulesets › New ruleset › Import a ruleset**, once for each file in `.github/rulesets/`:
   - `main.json`: changes to `main` need a pull request and passing checks, with no exceptions, and nobody can force-push or delete it.
   - `release-tags.json`: only `c-archer` and `chris-archer-whisky` can create, move or delete `v*` tags.

   GitHub does not read these files by itself. After changing one, import it again and delete the old ruleset.
3. Leave release immutability **off** here. The binaries are added after the release is published, which immutability would refuse.
4. **Settings › Collaborators and teams**: anyone with Write access can replace the files of a release, and a server trusts the checksums it finds there. Give it to nobody who shouldn't be able to change production servers.
