#!/usr/bin/env bash
# Install the Lifna Pod agent on an Ubuntu 22.04 or 24.04 server and enrol it with Lifna Core.
#
#   curl -fsSLO https://raw.githubusercontent.com/lifnaio/lifna-pod/main/deploy/install.sh
#   sudo bash install.sh --core-url https://app.lifna.io --token lpe_...
#
# Read this script before running it as root.
set -euo pipefail

CORE_URL=""
TOKEN=""
VERSION="${LIFNA_POD_VERSION:-latest}"
BINARY=""
CONFIGURE_FIREWALL=0
REPO="lifnaio/lifna-pod"

usage() {
    cat <<USAGE
Usage: install.sh --core-url URL --token TOKEN [--version vX.Y.Z] [--binary PATH] [--configure-firewall]

  --core-url            Lifna Core URL, for example https://app.lifna.io
  --token               Single-use enrolment token from Core (lifna:pod-register)
  --version             Release to install (default: latest)
  --binary              Install this local binary instead of downloading a release
  --configure-firewall  Enable UFW allowing only SSH, HTTP and HTTPS inbound
USAGE
}

while [ $# -gt 0 ]; do
    case "$1" in
        --core-url) CORE_URL="$2"; shift 2 ;;
        --token) TOKEN="$2"; shift 2 ;;
        --version) VERSION="$2"; shift 2 ;;
        --binary) BINARY="$2"; shift 2 ;;
        --configure-firewall) CONFIGURE_FIREWALL=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Unknown option $1" >&2; usage; exit 2 ;;
    esac
done

[ "$(id -u)" -eq 0 ] || { echo "Run as root (sudo)." >&2; exit 1; }
[ -n "$CORE_URL" ] && [ -n "$TOKEN" ] || { usage; exit 2; }
# In a subshell: os-release defines VERSION, which would clobber the agent version chosen above.
OS_ID="$(. /etc/os-release && echo "${ID:-}")"
OS_NAME="$(. /etc/os-release && echo "${PRETTY_NAME:-unknown}")"
[ "$OS_ID" = "ubuntu" ] || echo "Warning: only Ubuntu 22.04 and 24.04 are tested; continuing on ${OS_NAME}." >&2

case "$(uname -m)" in
    x86_64) ARCH=amd64 ;;
    aarch64|arm64) ARCH=arm64 ;;
    *) echo "Unsupported architecture $(uname -m)" >&2; exit 1 ;;
esac

echo "==> Installing Docker and base packages"
export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -y -q ca-certificates curl docker.io
systemctl enable --now docker

echo "==> Creating the lifna-pod user"
if ! id lifna-pod >/dev/null 2>&1; then
    useradd --system --home /etc/lifna-pod --shell /usr/sbin/nologin lifna-pod
fi
# Docker access is root-equivalent; the agent is the only process given it.
usermod -aG docker lifna-pod
install -d -m 0700 -o lifna-pod -g lifna-pod /etc/lifna-pod

echo "==> Installing the agent"
if [ -n "$BINARY" ]; then
    install -m 0755 "$BINARY" /usr/local/bin/lifna-pod
else
    if [ "$VERSION" = "latest" ]; then
        BASE="https://github.com/${REPO}/releases/latest/download"
    else
        BASE="https://github.com/${REPO}/releases/download/${VERSION}"
    fi
    TMP="$(mktemp -d)"
    trap 'rm -rf "$TMP"' EXIT
    curl -fsSL -o "$TMP/lifna-pod_linux_${ARCH}" "$BASE/lifna-pod_linux_${ARCH}"
    curl -fsSL -o "$TMP/checksums.txt" "$BASE/checksums.txt"
    (cd "$TMP" && grep " lifna-pod_linux_${ARCH}\$" checksums.txt | sha256sum -c -)
    install -m 0755 "$TMP/lifna-pod_linux_${ARCH}" /usr/local/bin/lifna-pod
fi
/usr/local/bin/lifna-pod version

if [ "$CONFIGURE_FIREWALL" -eq 1 ]; then
    echo "==> Configuring UFW (SSH, HTTP, HTTPS inbound only; Core needs no inbound port)"
    apt-get install -y -q ufw
    ufw default deny incoming
    ufw default allow outgoing
    ufw allow OpenSSH
    ufw allow 80/tcp
    ufw allow 443/tcp
    ufw --force enable
fi

echo "==> Enrolling with ${CORE_URL}"
runuser -u lifna-pod -- env LIFNA_POD_DIR=/etc/lifna-pod /usr/local/bin/lifna-pod enrol "$CORE_URL" "$TOKEN"

echo "==> Starting the agent"
SERVICE_URL="https://raw.githubusercontent.com/${REPO}/main/deploy/lifna-pod.service"
# BASH_SOURCE is unset when the script is piped into bash.
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" && pwd)"
if [ -f "$SCRIPT_DIR/lifna-pod.service" ]; then
    install -m 0644 "$SCRIPT_DIR/lifna-pod.service" /etc/systemd/system/lifna-pod.service
else
    curl -fsSL -o /etc/systemd/system/lifna-pod.service "$SERVICE_URL"
fi
systemctl daemon-reload
systemctl enable lifna-pod
# restart, not start: a re-enrol must make a running agent read its new enrolment.
systemctl restart lifna-pod
echo "Done. Check with: systemctl status lifna-pod && lifna-pod status"
