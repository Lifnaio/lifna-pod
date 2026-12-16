# Lifna Pod

The Lifna Pod agent runs on a server that hosts websites and takes orders from Lifna Core. It works with a self-hosted Core or with Lifna Cloud, and the same agent runs on Hetzner or any Ubuntu server with root and Docker.

This is an early release. The agent enrols with Core, reports health and capacity, and runs a small set of signed site operations (below). Git deploys and the web shell come in later releases.

## How it talks to Core

- **Outbound only.** The agent dials Core over HTTPS, and nothing on the Pod listens for Core. Plain HTTP is only accepted for `localhost`.
- **Its own key.** At enrolment the agent generates an Ed25519 key pair in `/etc/lifna-pod/pod.key` (mode 0600). Only the public key goes to Core.
- **Single-use enrolment.** Core issues a token that works once and expires after 15 minutes.
- **Every request signed.** Requests carry a timestamp, a random nonce and a signature over method, URI, timestamp, nonce and body hash. Core rejects stale timestamps and reused nonces, so captured requests can't be replayed.
- **Revocable.** Core can revoke a Pod, and the Pod's own operator can run `lifna-pod disconnect`. Either way the sites on the server keep serving.
- **No shell on the host.** Core can only ask for operations from a fixed, versioned catalogue that the Pod advertises, and every job is signed with a Core key the Pod pinned at enrolment. Commands Core runs with `environment.exec` stay inside one site's own container, as `www-data`; Core never gets a shell on the host.

## Operations

| Operation | What it does |
|---|---|
| `pod.reconcile@1` | Lists the Lifna containers on the server. |
| `environment.ensure@1` | Creates or recreates an environment container, its volume, its password-protected Redis sidecar and, when the site has it, the environment's own Meilisearch (no published port, master key passed in an env file, memory-limited, index on its own volume), writes `lifna.settings.php` and waits until it is healthy. With `routing` set, it also makes sure the Pod's router runs (below). With `git` set, it mounts the environment's git mirror read-only so the runner clones the site from it on first boot and runs `composer install`. |
| `git.fetch@1` | Fetches a site's repository (https only) into the environment's bare mirror volume. The token goes to a throwaway container that mounts only the mirror, through an env file, and is never written to the mirror or the tenant container. |
| `git.push@1` | Publishes a branch from an environment's checkout. A throwaway container mounts the checkout read-only and copies the commits into the mirror with the mirror's own git, so the site's hooks never run; the push then goes from the mirror with the token in an env file. |
| `environment.exec@1` | Runs one command (an argv, no shell added) inside the environment's own container as `www-data` in `/var/www/html`, with optional extra environment variables and stdin. This is how Core runs Composer, local git, SQL and the site's own deploy and build commands. It reaches nothing beyond that container. |
| `database.ensure@1` | Runs the site's MariaDB sidecar (`lifna-<site>-db`, no published port, root password in an env file) on the site's network and creates the environment's database and user. |
| `environment.start@1` / `environment.stop@1` | Starts or stops an existing environment. Stopping also stops its Meilisearch. |
| `environment.health@1` | Reports container state and, optionally, the HTTP status from inside the container. |
| `environment.drush@1` | Runs a drush command inside the environment's own container as `www-data`. |
| `resources.remove@1` | Removes containers and volumes of one site. |
| `environment.backup@1` | Takes a consistent copy of the environment's SQLite database (SQLite's online backup) and a tarball of `sites/default/files`, encrypts both on the Pod and uploads them to presigned object storage URLs Core hands over. |
| `environment.restore@1` | Downloads a backup from presigned URLs, checks its SHA-256, decrypts it and checks the gzip stream, and only then replaces the database and files. |

## Backups

Backups never pass through Core and the Pod never holds storage credentials. For each backup Core sends a short-lived presigned upload URL per archive and a key that only opens that one backup, derived from Core's `LIFNA_BACKUP_ENCRYPTION_KEY`. Archives are encrypted before they leave the server, in libsodium's secretstream format (XChaCha20-Poly1305, 1 MiB chunks) with a `LIFNA-BK2` header that carries the backup's key id, so Core reads them with PHP's sodium functions and a truncated or altered archive is refused. Presigned query strings are kept out of errors sent back to Core.

Each site gets its own Docker network (`lifna-<site>-net`), so sites that share a Pod cannot reach each other's containers. Every operation checks names against the site they belong to and the `lifna.site` label on existing containers, so a job can't touch another site's or a non-Lifna workload. Images, labels and environment variable names are validated, only `lifna.*` and `traefik.*` labels are allowed, and environment values go to Docker through a 0600 env file, never the process list. Multi-line environment values are refused for now.

## Public routing

When Core asks for it, the Pod runs one Traefik container, `lifna-router`, on ports 80 and 443. It routes by the `traefik.*` labels Core puts on each environment, redirects HTTP to HTTPS and gets certificates from Let's Encrypt with the TLS-ALPN challenge, keeping them in the `lifna-router-acme` volume. It only routes containers that carry a `lifna.site` label, and it joins each site's network one by one rather than putting sites on a shared network. It reads the Docker socket read-only to see the labels.

Point each environment's hostname, or a wildcard for the site domain, at the Pod's public IP before creating the environment, or the certificate request fails.

The wire format is protocol version 1.0. `internal/protocol` includes a test vector generated by Core, so both sides sign identically.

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

1. Installs Docker from Ubuntu's packages.
2. Creates a `lifna-pod` system user.
3. Downloads the release binary and checks it against `checksums.txt`.
4. Enrols the Pod with Core.
5. Starts the hardened `lifna-pod` systemd service.

Add `--configure-firewall` to allow only SSH, HTTP and HTTPS inbound.

The `lifna-pod` user is in the `docker` group, which is root-equivalent on the host. It's the only account that should be.

## Commands

| Command | What it does |
| --- | --- |
| `lifna-pod enrol <core-url> <token>` | Enrol with Core |
| `lifna-pod run` | Send heartbeats (systemd runs this) |
| `lifna-pod status` | Show enrolment and connection state |
| `lifna-pod disconnect` / `reconnect` | Stop or resume talking to Core; sites keep serving |
| `lifna-pod version` | Agent and protocol versions |

## Develop

```sh
go test ./...
go build ./cmd/lifna-pod
```

The agent uses only the Go standard library.

## Licence

MIT. See [LICENSE](LICENSE).
