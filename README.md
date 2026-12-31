# Lifna Pod

The Lifna Pod agent runs on a server that hosts websites and takes orders from Lifna Core. It works with a self-hosted Core or with Lifna Cloud, and the same agent runs on Hetzner or any Ubuntu server with root and Docker.

This is an early release. The agent enrols with Core, reports health and capacity, and runs a small set of signed site operations (below). Git deploys and the web shell come in later releases.

## How it talks to Core

- **Outbound only.** The agent dials Core over HTTPS, and nothing on the Pod listens for Core. Plain HTTP is only accepted for `localhost`.
- **Its own key.** At enrolment the agent generates an Ed25519 key pair in `/etc/lifna-pod/pod.key` (mode 0600). Only the public key goes to Core.
- **Single-use enrolment.** Core issues a token that works once and expires after 15 minutes.
- **Every request signed.** Requests carry a timestamp, a random nonce and a signature over method, URI, timestamp, nonce and body hash. Core rejects stale timestamps and reused nonces, so captured requests can't be replayed.
- **What it reports.** Heartbeats carry the server's version, capacity and load. Once every five minutes one also carries the CPU and memory each Lifna container used, read from its cgroup, so Core can show what a site's web server, database and cache use. Nothing from inside a container is read.
- **Revocable.** Core can revoke a Pod, and the Pod's own operator can run `lifna-pod disconnect`. Either way the sites on the server keep serving.
- **No shell on the host.** Core can only ask for operations from a fixed, versioned catalogue that the Pod advertises, and every job is signed with a Core key the Pod pinned at enrolment. Commands Core runs with `environment.exec` stay inside one site's own container, as `www-data`; Core never gets a shell on the host.

## Operations

| Operation | What it does |
|---|---|
| `pod.reconcile@1` | Lists the Lifna containers on the server. A refresh's retained original (`…--prev-<id>`) and unstarted replacement (`…--next-<id>`) are marked `transient` with role `runner-rollback` / `runner-candidate`, so they are never taken for environments. |
| `environment.ensure@1` | Creates or recreates an environment container, its volume, its password-protected cache sidecar (Valkey or Redis, whichever image Core sends). A sidecar on a different image is replaced safely: the new image is pulled and checked for this host's platform first (a registry outage or bad reference leaves the old sidecar serving), the old sidecar is stopped and kept as `…-redis--prev`, and the new one must answer an authenticated PING within 30 seconds or the old one is put back and started. Only the cache is emptied and, when the site has it, the environment's own Meilisearch (no published port, master key passed in an env file, memory-limited, index on its own volume), the environment's own RabbitMQ (the same, with a fixed hostname so its data survives the container being recreated, and only Core's user, password and memory setting accepted), writes `lifna.settings.php` and waits until it is healthy. The runner image is pulled (a digest reference is pulled when missing and checked against its digest and the host's platform) before the old container is removed, so a registry outage or a bad image leaves the environment serving; if a tag can't be pulled, the copy the Pod already has is used only when there is one. The container is then started with `--pull=never`. The environment container gets a process limit (2048 unless Core sends `limits.pids`) and, when Core sends `limits.memory`, a memory cap with no swap, so one site can't starve the others on a shared Pod. With `routing` set, it also makes sure the Pod's router runs (below). With `git` set, it mounts the environment's git mirror read-only so the runner clones the site from it on first boot and runs `composer install`. |
| `git.fetch@1` | Fetches a site's repository (https only) into the environment's bare mirror volume. The token goes to a throwaway container that mounts only the mirror, through an env file, and is never written to the mirror or the tenant container. |
| `git.push@1` | Publishes a branch from an environment's checkout. A throwaway container mounts the checkout read-only and copies the commits into the mirror with the mirror's own git, so the site's hooks never run; the push then goes from the mirror with the token in an env file. |
| `environment.exec@1` | Runs one command (an argv, no shell added) inside the environment's own container as `www-data` in `/var/www/html`, with optional extra environment variables and stdin. This is how Core runs Composer, local git, SQL and the site's own deploy and build commands. It reaches nothing beyond that container. |
| `database.ensure@1` | Runs the site's MariaDB sidecar (`lifna-<site>-db`, no published port, root password in an env file) on the site's network and creates the environment's database and user. |
| `environment.start@1` / `environment.stop@1` | Starts or stops an existing environment. Stopping also stops its Meilisearch and RabbitMQ. |
| `environment.limits@1` | Changes a running environment's memory cap in place (`docker update`), with no restart. Refuses to lower it to near or below what the site is using, unless `force` says the server is about to restart anyway. |
| `site.resources@1` | Sets how much memory a site's MariaDB (`innodb_buffer_pool_size`) and cache (`maxmemory`) may use, and the database's CPU priority when the server is busy (`docker update --cpu-shares`; idle CPU stays free for anyone). All of it changes while they run, and both sizes are written inside the container so they survive a restart. A full cache drops its least used entries, but never keys without an expiry, such as cache tag counters or queues. Fails when a database doesn't come down to a smaller size, so Core doesn't hand that memory to another site. |
| `environment.health@1` | Reports container state and, optionally, the HTTP status from inside the container. `image` is the reference the container was created from; `image_id` is the image it actually runs and `repo_digests` the registry digests Docker verified for it. A Docker failure is an error, not "no container". While a runner refresh is open it also reports `runner_transaction`. |
| `environment.refresh-runner@1` | Replaces only the environment's runner container with a new image, transactionally, and rolls back to the original container if anything fails after the switch. See [Runner refresh](#runner-refresh). Only offered by agents with a state directory for its journal. |
| `environment.refresh-runner@2` | The same refresh, which also takes `git` (`mirror_volume`, `url`, `branch`) to mount the site's git mirror read-only on the replacement. Core uses it to connect a repository to a running site: the original keeps serving until the replacement passes the same health checks, and comes back if it doesn't. It runs even when the image is already current, refuses to swap one mirror for another, and accepts only the site's own `lifna-<site>-…-git` volume. |
| `environment.drush@1` | Runs a drush command inside the environment's own container as `www-data`. |
| `resources.remove@1` | Removes containers and volumes of one site. |
| `environment.backup@1` | Dumps the environment's MariaDB database with `drush sql:dump` (single transaction; drush reads the credentials from Drupal's settings, so the Pod never handles the database password) and a tarball of `sites/default/files`, encrypts both on the Pod and uploads them to presigned object storage URLs Core hands over. |
| `environment.backup@2` | The same, for any choice of the database, public files and the site's code. Core uses it for site exports. The code archive leaves out `vendor`, git history, uploads, settings files and anything that commonly holds a secret (`.env`, keys, `auth.json`, private files). With `scrub`, personal data is removed from the database first ([below](#developer-copies)) and nothing is uploaded if that fails. |
| `agent.upgrade@1` | Downloads a newer agent release, checks it against the SHA-256 in the signed job and hands it to the root updater (below). Only advertised on Pods where the updater is installed. |
| `environment.restore@1` | Downloads a backup from presigned URLs, checks its SHA-256, decrypts it and checks the gzip stream, and only then replaces the database and files. |
| `environment.export@1` | Copies the database, public files or both to presigned URLs as plain gzip, for a developer to pull. With `scrub`, personal data is removed first (below) and nothing is uploaded if that fails. |
| `environment.import@1` | Replaces the database, public files or both with an upload from a developer. Checks the SHA-256 and free disk, refuses links and paths outside `files/`, and imports the database into a temporary one first. The result's `changed` says whether the site was touched. |

## Developer copies

`environment.export` and `environment.import` never pass through Core either. Their archives are not sealed, because the developer's own machine reads and writes them; Core deletes them afterwards.

To scrub a copy, the Pod loads the dump into a temporary database in the site's own MariaDB, empties caches, sessions, logs and other working tables, runs the rules Core sent and dumps the result. The live database is only read. Rules and uploaded dumps run as a temporary user that can reach only the temporary database, in a client that runs as `nobody` in sandbox mode. A rule may be skipped only when its table doesn't exist. Any other failure stops the copy.

## Backups

Backups never pass through Core and the Pod never holds storage credentials. For each backup Core sends a short-lived presigned upload URL per archive and a key that only opens that one backup, derived from Core's `LIFNA_BACKUP_ENCRYPTION_KEY`. Archives are encrypted before they leave the server, in libsodium's secretstream format (XChaCha20-Poly1305, 1 MiB chunks) with a `LIFNA-BK2` header that carries the backup's key id, so Core reads them with PHP's sodium functions and a truncated or altered archive is refused. Presigned query strings are kept out of errors sent back to Core.

Each site gets its own Docker network (`lifna-<site>-net`), so sites that share a Pod cannot reach each other's containers. Every operation checks names against the site they belong to and the `lifna.site` label on existing containers, so a job can't touch another site's or a non-Lifna workload. Images, labels and environment variable names are validated, only `lifna.*` and `traefik.*` labels are allowed, and environment values go to Docker through a 0600 env file, never the process list. Multi-line environment values are refused for now.

## Public routing

When Core asks for it, the Pod runs one Traefik container, `lifna-router`, on ports 80 and 443. It routes by the `traefik.*` labels Core puts on each environment, redirects HTTP to HTTPS and gets certificates from Let's Encrypt with the TLS-ALPN challenge, keeping them in the `lifna-router-acme` volume. It only routes containers that carry a `lifna.site` label, and it joins each site's network one by one rather than putting sites on a shared network. It reads the Docker socket read-only to see the labels.

Point each environment's hostname, or a wildcard for the site domain, at the Pod's public IP before creating the environment, or the certificate request fails.

The wire format is protocol version 1.0. `internal/protocol` includes a test vector generated by Core, so both sides sign identically.

## Updates

**Agent upgrades.** When Core moves to a new agent release it sends each Pod a signed `agent.upgrade@1` job carrying the release URL and the binary's SHA-256 for each architecture. The agent, which has no root, downloads the binary into `/etc/lifna-pod/upgrade`, checks the hash, reports the job done and only then leaves a request file. A root `lifna-pod-update.path` unit sees it and runs `lifna-pod self-update`, which copies the binary somewhere the agent can't write, checks the hash again and that it runs, keeps the current binary as `lifna-pod.previous`, swaps it in, refreshes the host setup from the new release and restarts the agent. The new agent marks itself healthy after its first successful heartbeat. If that doesn't happen within three minutes, the updater puts the previous binary back and restarts it. Either way the outcome reaches Core with the next heartbeat. The agent pauses jobs while the swap happens.

**Security updates.** `unattended-upgrades` installs Ubuntu security updates every day. When one needs a restart (a kernel, for example), `lifna-pod-reboot.timer` restarts the server at 04:00 server time. It waits up to 30 minutes for a running job or agent upgrade to finish and otherwise tries again the next night. Every Lifna container runs with `--restart unless-stopped`, so sites come back by themselves, usually within a minute or two. Environments that were stopped stay stopped. Heartbeats tell Core when a restart is pending. To use another time, add a systemd drop-in for `lifna-pod-reboot.timer`.

**Host hardening.** `install-host-config` (run by the installer and again after every agent upgrade) also:

- turns off SSH password and keyboard-interactive logins and allows root by key only, through `/etc/ssh/sshd_config.d/10-lifna-pod.conf`. It only does this when root already has an authorized key, checks the result with `sshd -t` and removes the file again if sshd rejects it;
- installs `fail2ban`, whose Ubuntu package bans repeated SSH failures;
- adds log rotation (10 MB × 3 per container) and `live-restore` to `/etc/docker/daemon.json`, so one noisy site can't fill the disk and a Docker package upgrade doesn't stop the sites. Settings already in that file are kept. Docker is reloaded, never restarted, so rotation reaches each container the next time it is created.

Pods installed before v0.3.0 have neither the updater nor the restart timer. Run the installer once more (Re-enrol in Core) to add them.

These cover the host only. PHP lives in the Drupal runner image, not in Ubuntu's packages, so a PHP fix reaches a site only when Core moves its environment onto a newer runner, which it does with `environment.refresh-runner` (below).

## Runner refresh

`environment.refresh-runner@1` moves one existing environment onto a new Drupal runner image, for example a PHP security build. It touches only the runner container: not the router, Redis, MariaDB, Meilisearch or RabbitMQ, not git, DNS or Drupal's dependencies, and never a volume. It never prunes images.

**Parameters.** `site`, `container`, `volume`, `network` (checked against the running container), `image`, and optionally `require_digest` (refuse anything but a digest reference), `php_version` (`8.3`), `minimum_php` (`8.3.31`), `host` (sent as the Host header of the app check), `route_host` (also check the site through the Pod's router), `health_timeout_seconds` (300), `stable_seconds` (15), `rollback_timeout_seconds` (600) and `stop_timeout_seconds` (30).

**Before anything changes** (a failure here is `preflight_failed` and the site keeps serving exactly as it was):

1. The image is prepared. A digest reference is inspected locally, pulled by `repo@sha256:…` if missing, and must then list that repository digest and be built for the Pod's platform. The registry digest names a manifest or a multi-platform index, so it is never compared with Docker's local image ID; the local ID is recorded and used from here on. A tag is always pulled; a security refresh never falls back to a cached tag.
2. `php -r 'echo PHP_VERSION;'` runs in a throwaway container from that image with no volume, no environment variables, no network, no capabilities and not the runner's entrypoint. The version must match `php_version` and be at least `minimum_php`: a digest proves which image it is, not that it is patched.
3. The running container is inspected and turned back into the spec `environment.ensure` would have used (labels, tenant environment variables, volume and git mirror mounts, network, restart policy, memory and process limits), and validated the same way. Environment entries that are just the old image's defaults, such as `PHP_VERSION`, are dropped so the new image's apply. Anything ensure would not have created (another mount, network or label, a different restart policy) is drift, and the refresh stops with an error that says what drifted.
4. The current container's health is checked (the baseline, below). An environment that is already unhealthy, stopped, or has no `composer.json` or `vendor/autoload.php` (where the runner's entrypoint would scaffold, clone or `composer install` on start) is refused, so an old problem is never blamed on the new runner.
5. If the container already runs the verified image ID, the result is `already_current`, still after the health check.

**The transaction.** A journal for the environment is written to `<state dir>/runner-transactions/<container>.json` (temp file, fsync, rename, fsync of the folder) before each step, recording the original container's ID, image ID and reference, the replacement's name and ID, the baseline and the stage. The environment's lifecycle lock is held throughout, and `environment.ensure`, `start`, `stop`, `exec`, `drush`, `backup`, `restore` and `resources.remove` refuse to run while a refresh of that environment is unresolved.

| Stage | What happens |
|---|---|
| `prepared` | A copy of `sites/default/settings.php` (with its and the folder's permissions) is kept in `/var/www/html/.lifna-runner-<id>/`, and the `.lifna-runner-refresh` marker tells the runner's entrypoint to skip its startup repair pass. |
| `creating_candidate` | `docker create --pull=never` makes `<container>--next-<id>` from the verified image with the same configuration, plus a `lifna.runner_txn` label. It is not started, so it takes no traffic: Traefik only routes running containers. Its image ID is checked against the verified one. |
| `stopping_original` | `docker stop` (graceful), then a check that it really stopped, so two runners never share the writable volume. |
| `renaming_original` | The original becomes `<container>--prev-<id>`. It is kept, not removed. |
| `renaming_candidate` | The replacement takes the environment's name, so its Docker DNS name on the site network and its routing labels are those of the original. |
| `starting_candidate` | `docker start`. Nothing here needs the registry. |
| `validating` | The health checks below, with bounded retries. |
| `committed` | Written only after the checks pass. The retained original is then removed by ID, after checking it is still the stopped `…--prev-<id>` of this site. The journal moves to `history/`. A cleanup failure is reported as `cleanup_error` and retried by recovery; it never touches the healthy replacement and doesn't block the environment. |

Destructive steps address containers by ID and check their `lifna.site` (and, for the replacement, `lifna.runner_txn`) label first.

**Health.** Every check must pass on the same attempt, then the container must stay up for `stable_seconds` without restarting:

- the container runs, isn't restarting, and runs the verified image ID;
- Docker's health check, where the image has one, reports healthy;
- `php` reports the version the probe saw;
- the Drupal document root exists, and the web server answers `/lifna-healthz`;
- `/` (with the site's Host header and `X-Forwarded-Proto: https`) answers 2xx, or a redirect that isn't to `install.php`, `update.php`, `authorize.php` or a maintenance page. 401 or 403 are accepted only when the site answered the same before the refresh (IP allow-lists, basic auth);
- `drush status --field=bootstrap` reports Successful, when it did before;
- with `route_host`, the router answers for the site over loopback, when it did before.

Docker's running state and the static `lifna-healthz` file only prove Apache is up, so they are never enough on their own.

**Rollback.** Any failure after the original is stopped runs the rollback in its own context with its own deadline, so a cancelled or timed-out job still rolls back. The forward path ends `rollback_timeout_seconds` before the job deadline, so the rollback also finishes inside the job and the server reads a real outcome; a job whose timeout leaves less than a minute for the forward path is refused before anything changes. It works from Docker's real state, not from the stage, so it handles partial command failures the same way:

1. Find this refresh's replacement by ID (or by its unique name and `lifna.runner_txn` label if the create was cut short), stop it and remove it, and check it is gone. The original is never started while the replacement might still be writing.
2. Check the original container still exists with its image and site, and rename it back if needed. If its name is taken by anything else, stop.
3. Start it if it was running, and require the same health it had in the baseline.
4. Compare `settings.php` with the copy; if the content or permissions changed, put the copy back with its permissions.

No image is pulled, nothing is rebuilt, and the old container is never reconstructed from a mutable tag: it is the same container. The result is `rolled_back` (the job fails; the environment serves on its previous, possibly still vulnerable, image) or `rollback_failed`, when the journal stays at `rollback_failed` with the error and blocks the environment until it is recovered.

**Restart recovery.** When the agent starts, before it runs any job, it settles every journal it finds: a `committed` one is cleaned up, anything earlier is rolled back with the steps above. A refresh job that finds an unresolved journal for its environment tries the same recovery and, if it can't finish, returns `recovery_pending` without starting another replacement.

**Manual recovery.** A `rollback_failed` or `recovery_pending` result means someone has to look. The journal names the original container (`original.id`, renamed `…--prev-<id>` if the switch got that far) and the replacement; both are kept, and so is the settings copy in `/var/www/html/.lifna-runner-<id>/`. Fix the cause (disk space, Docker), then restart the agent (`systemctl restart lifna-pod`) to retry recovery, or put the original back by hand (`docker rm -f <replacement id>; docker rename <original id> <container>; docker start <original id>`) and move the journal into `history/`.

**Data.** A runner refresh restarts the site on the same volume and database. It doesn't restore data: rolling back the container does not undo anything the new runner wrote to the database or files while it ran, and the Pod never restores a database or volume automatically, because that would throw away real users' changes. Core requires a recent backup before it refreshes a production environment.

## Install on a server

You need Ubuntu 22.04 or 24.04 and root access. Start by registering the server in Core:

```sh
php artisan lifna:pod-register "Hetzner Pod 1" --pool=production
```

Then run the installer on the server with the token Core printed:

```sh
curl -fsSLO https://raw.githubusercontent.com/lifnaio/lifna-pod/main/deploy/install.sh
less install.sh   # read it first
sudo bash install.sh --core-url https://app.lifna.io --token lpe_...
```

The installer does the following:

1. Installs Docker and `unattended-upgrades` from Ubuntu's packages.
2. Creates a `lifna-pod` system user.
3. Downloads the release binary and checks it against `checksums.txt`.
4. Enrols the Pod with Core.
5. Installs the hardened `lifna-pod` systemd service, the updater and the nightly restart timer, and starts the agent.

Add `--configure-firewall` to allow only SSH, HTTP and HTTPS inbound.

The `lifna-pod` user is in the `docker` group, which is root-equivalent on the host. It's the only account that should be.

## Commands

| Command | What it does |
| --- | --- |
| `lifna-pod enrol <core-url> <token>` | Enrol with Core |
| `lifna-pod run` | Send heartbeats (systemd runs this) |
| `lifna-pod status` | Show enrolment and connection state |
| `lifna-pod disconnect` / `reconnect` | Stop or resume talking to Core; sites keep serving |
| `lifna-pod install-host-config` | As root: install the systemd units, updater, restart timer and apt settings (the installer runs it) |
| `lifna-pod self-update` | As root: install an upgrade the agent staged (`lifna-pod-update.service` runs it) |
| `lifna-pod reboot-if-required` | As root: restart if a security update needs it (`lifna-pod-reboot.timer` runs it at 04:00) |
| `lifna-pod version` | Agent and protocol versions |

## Develop

```sh
go test ./...
go build ./cmd/lifna-pod
```

`internal/ops/runner_integration_test.go` runs a real runner refresh, a rollback and a no-op refresh against the local Docker daemon, with a throwaway registry and images built from `php:8.2-cli-alpine` and `php:8.3-cli-alpine`. `internal/ops/redis_integration_test.go` moves a real cache sidecar from `redis:7-alpine` to `valkey/valkey:9-alpine`, then checks that an unpullable image leaves it alone and that an image which starts but never answers is rolled back. Both are behind a build tag and an environment variable:

```sh
LIFNA_DOCKER_INTEGRATION=1 go test -tags integration -run Integration -v ./internal/ops/
```

The agent uses only the Go standard library.

Releases are published and approved by the maintainer: see [docs/releasing.md](docs/releasing.md).

## Licence

MIT. See [LICENSE](LICENSE).
