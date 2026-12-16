#!/usr/bin/env bash
set -e

# usage: debinstall.sh [-d DOMAIN] [-p PASSWORD] [-xray] [-u]
#   -d DOMAIN   request a Let's Encrypt certificate for DOMAIN (certbot
#               standalone, :80 released by stopping nginx). Without -d a
#               self-signed certificate is generated so TLS can start.
#   -p PASSWORD set root password for copyparty (and 3x-ui/http if -xray)
#   -xray       install 3x-ui panel and import configs/inbounds/*.json
#   -u          update release binaries only (skips apt, clone, venv, configs)
DOMAIN=""
COPYPARTY_PASS=""
INSTALL_XRAY=""
UPDATE_ONLY=""
args=()
for a in "$@"; do
    case "$a" in
        --xray|-xray) args+=("-x") ;;
        *) args+=("$a") ;;
    esac
done
set -- "${args[@]}"
usage() { echo "usage: $0 [-d DOMAIN] [-p PASSWORD] [-xray] [-u]" >&2; }
while getopts ":d:p:xubh" opt; do
    case "$opt" in
        d) DOMAIN="$OPTARG" ;;
        p) COPYPARTY_PASS="$OPTARG" ;;
        x) INSTALL_XRAY=1 ;;
        u|b) UPDATE_ONLY=1 ;;
        h) usage; exit 0 ;;
        *) usage; exit 1 ;;
    esac
done

BOT_DIR="/opt/srtunnel"
REPO="https://raw.githubusercontent.com/kunshakolime/srtunnel/main/"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# repo root is parent of scripts/ when installed from clone
REPO_ROOT="$(cd "$SCRIPT_DIR/.." 2>/dev/null && pwd || echo "$SCRIPT_DIR")"

if [[ -f "$REPO_ROOT/configs/config.template.yaml" && -f "$REPO_ROOT/app/cli.py" ]]; then
    BOT_DIR="$REPO_ROOT"
    echo "Detected existing repo at $BOT_DIR — skipping clone."
elif [[ -f "$SCRIPT_DIR/configs/config.template.yaml" && -f "$SCRIPT_DIR/app/cli.py" ]]; then
    BOT_DIR="$SCRIPT_DIR"
    echo "Detected existing repo at $BOT_DIR — skipping clone."
fi

die() { echo "ERROR: $*" >&2; exit 1; }
fetch() { local src="$1" dst="$2"; [[ "$src" == http* ]] || src="${REPO}$src"; curl -fsSL "$src" -o "$dst" || echo "WARNING: failed to fetch $src"; }

# ── Distro Check ──────────────────────────────────────────────────────────────
[ -f /etc/os-release ] || die "Cannot detect Linux distro."
source /etc/os-release
case "$ID" in debian|ubuntu) ;; *) die "Distro $ID not supported." ;; esac

# ── Release binaries definition ──────────────────────────────────────────────
BIN_DIR="/usr/local/libexec/srtunnel"
ARCH="$(dpkg --print-architecture 2>/dev/null || uname -m)"
case "$ARCH" in
    amd64|x86_64)  ARCH=amd64 ;;
    arm64|aarch64) ARCH=arm64 ;;
    *) die "Architecture $ARCH not supported." ;;
esac

install_bins() {
    local base_url="https://github.com/kunshakolime/srtunnel/releases/latest/download"
    local bins=()
    case "$ARCH" in
        amd64) bins=(badvpn-udpgw vaydns-server hysteria2 udp-custom udp-zivpn ipmask_tool traffic_meter_user) ;;
        arm64) bins=(badvpn-udpgw udp-zivpn ipmask_tool traffic_meter_user) ;;
    esac

    mkdir -p "$BIN_DIR"
    echo "Downloading $ARCH binaries..."
    for b in "${bins[@]}"; do
        curl -fsSL "$base_url/${b}-${ARCH}" -o "$BIN_DIR/.tmp.$b" && \
            chmod 0755 "$BIN_DIR/.tmp.$b" && \
            mv -f "$BIN_DIR/.tmp.$b" "$BIN_DIR/$b" || \
            echo "WARNING: failed to download ${b}-${ARCH}" >&2
    done

    curl -fsSL "$base_url/traffic_meter.bpf.o" -o "$BIN_DIR/.tmp.traffic_meter.bpf.o" && \
        chmod 0644 "$BIN_DIR/.tmp.traffic_meter.bpf.o" && \
        mv -f "$BIN_DIR/.tmp.traffic_meter.bpf.o" "$BIN_DIR/traffic_meter.bpf.o" || \
        echo "WARNING: failed to download traffic_meter.bpf.o" >&2
}

if [[ "$UPDATE_ONLY" == "1" ]]; then
    echo "Updating binaries in $BIN_DIR..."
    install_bins
    echo "Restarting active services..."
    for s in badvpn hysteria2 slowdns udpcustom zivpn trafficmeter; do
        systemctl try-restart "$s.service" 2>/dev/null || true
    done
    echo "Binaries update complete."
    exit 0
fi

# ── APT Dependencies ──────────────────────────────────────────────────────────
echo "Installing base dependencies..."
apt update -qq
apt install -y -qq git openssh-server stunnel4 python3 python3-venv certbot curl openssl nano nftables nginx libnginx-mod-stream logrotate

apt install -y -t trixie-backports cockpit cockpit-files cockpit-system cockpit-networkmanager cockpit-storaged cockpit-packagekit
mkdir -p /etc/systemd/system/packagekit.service.d
cat > /etc/systemd/system/packagekit.service.d/10-netlink.conf <<'EOF'
[Service]
Environment=GIO_USE_NETWORK_MONITOR=netlink
ExecStart=
ExecStart=/usr/libexec/packagekitd --keep-environment
EOF
echo > /etc/cockpit/disallowed-users
mkdir -p /etc/systemd/system/cockpit.socket.d
echo -e "[Socket]\nListenStream=\nListenStream=127.0.0.1:9090" > /etc/systemd/system/cockpit.socket.d/listen.conf

{
    echo "[Session]"
    echo "IdleTimeout=0"
    echo
    echo "[WebService]"
    if [[ -n "$DOMAIN" ]]; then
        echo "Origins = https://$DOMAIN"
    fi
    echo "ProtocolHeader = X-Forwarded-Proto"
    echo "ForwardedForHeader = X-Forwarded-For"
    echo "AllowUnencrypted = true"
    echo "UrlRoot = /cockpit"
} > /etc/cockpit/cockpit.conf

systemctl daemon-reload
systemctl restart cockpit.socket
systemctl restart cockpit
systemctl restart packagekit

# ── Python deps are installed into a venv (see "Python venv" below) ─────────

if [[ "$BOT_DIR" != "$REPO_ROOT" && "$BOT_DIR" != "$SCRIPT_DIR" ]]; then
    git clone https://github.com/kunshakolime/srtunnel.git "$BOT_DIR"
fi
cd "$BOT_DIR"
srt() { "$BOT_DIR/venv/bin/python" "$BOT_DIR/app/cli.py" "$@"; }

# ── Release binaries ──────────────────────────────────────────────────────────
# Third-party binaries are GitHub release assets, not tracked in git.
# They live outside the checkout so `git clean` and repo updates cannot touch them.
install_bins

# The arm64 bundle is a subset of amd64; warn instead of failing at service start.
for b in badvpn-udpgw vaydns-server hysteria2 udp-custom udp-zivpn; do
    [ -x "$BIN_DIR/$b" ] || echo "WARNING: no $ARCH build for $b — its service(s) will fail" >&2
done

fetch "https://cdn.jsdelivr.net/gh/Loyalsoldier/v2ray-rules-dat@release/geoip.dat"   geoip.dat
fetch "https://cdn.jsdelivr.net/gh/Loyalsoldier/v2ray-rules-dat@release/geosite.dat" geosite.dat

# ── Python venv ───────────────────────────────────────────────────────────────
echo "Setting up Python venv..."
[ -d "$BOT_DIR/venv" ] || python3 -m venv "$BOT_DIR/venv"
"$BOT_DIR/venv/bin/pip" install --quiet --upgrade pip
"$BOT_DIR/venv/bin/pip" install --quiet -r "$BOT_DIR/requirements.txt"

ln -sf "$BOT_DIR/bin/srtunnel" /usr/sbin/srtunnel

# ── SSH tweak ─────────────────────────────────────────────────────────────
grep -qxF "/sbin/nologin" /etc/shells || echo "/sbin/nologin" >> /etc/shells

# ── Render Config (hardwired; never clobber an existing deployment) ────────
CONFIG_DIR="/root/.config/srtunnel"
mkdir -p "$CONFIG_DIR"
chmod 700 "$CONFIG_DIR"
for f in config.yaml xray.json zivpn.json udp-custom.json hysteria2.yaml hysteria1.json copyparty.conf; do
    if [ -f "configs/$f" ] && [ ! -f "$CONFIG_DIR/$f" ]; then
        mv "configs/$f" "$CONFIG_DIR/$f"
    fi
done
[ -f "$CONFIG_DIR/config.yaml" ]      || cp configs/config.template.yaml "$CONFIG_DIR/config.yaml"
[ -f "$CONFIG_DIR/xray.json" ]        || cp configs/xray.template.json "$CONFIG_DIR/xray.json"
[ -f "$CONFIG_DIR/zivpn.json" ]       || cp configs/zivpn.template.json "$CONFIG_DIR/zivpn.json"
[ -f "$CONFIG_DIR/udp-custom.json" ]  || cp configs/udp-custom.template.json "$CONFIG_DIR/udp-custom.json"
[ -f "$CONFIG_DIR/hysteria2.yaml" ]   || cp configs/hysteria2.template.yaml "$CONFIG_DIR/hysteria2.yaml"
[ -f "$CONFIG_DIR/hysteria1.json" ]   || cp configs/hysteria1.template.json "$CONFIG_DIR/hysteria1.json"
if [[ -n "$COPYPARTY_PASS" && ! -f "$CONFIG_DIR/copyparty.conf" ]]; then
    COPYPARTY_PASS="$COPYPARTY_PASS" python3 -c '
import os
from pathlib import Path
t = Path("configs/copyparty.template.conf").read_text()
Path("/root/.config/srtunnel/copyparty.conf").write_text(t.replace("root: changeme", "root: " + os.environ["COPYPARTY_PASS"], 1))
'
fi
for f in "$CONFIG_DIR"/*.yaml "$CONFIG_DIR"/*.json "$CONFIG_DIR"/copyparty.conf; do
    [ -f "$f" ] && chmod 600 "$f"
done
echo "Configs initialized from templates if missing — edit manually if needed."

# ── TLS certificate ───────────────────────────────────────────────────────────
# fullchain.pem / privkey.pem are the stable paths every consumer reads.
# `srtunnel cert` owns both the self-signed fallback and the certbot flow, so
# the same code is available after installation.
srt cert --selfsigned
if [[ -n "$DOMAIN" ]]; then
    srt cert -d "$DOMAIN" \
        || echo "WARNING: certbot failed for $DOMAIN — keeping the existing certificate." >&2
fi

# ── nginx: the default site binds :80 and conflicts with the stream front ────
rm -f /etc/nginx/sites-enabled/default

# ── silence the default Debian warranty banner (/etc/motd) ───────────────
: > /etc/motd

# ── SlowDNS key ───────────────────────────────────────────────────────────────
"$BIN_DIR/vaydns-server" -gen-key -privkey-file slowdns.key -pubkey-file slowdns.pub 2>/dev/null || true

# ── Render units, nginx, sshd drop-in, sysctl, stunnel, cockpit ───────────────
echo "Reconciling system configuration..."
srt reconcile
srt reconcile --only nginx-logrotate --force

if [[ "$INSTALL_XRAY" == "1" ]]; then
    XUI_PASS="${COPYPARTY_PASS:-iznotdesame}"
    echo "Installing 3x-ui..."
    XUI_NONINTERACTIVE=1 \
    XUI_USERNAME=root \
    XUI_PASSWORD="$XUI_PASS" \
    XUI_PANEL_PORT=57001 \
    XUI_WEB_BASE_PATH=3x-ui \
    XUI_SSL_MODE=none \
    XUI_SERVER_IP=127.0.0.1 \
    bash <(curl -Ls https://raw.githubusercontent.com/mhsanaei/3x-ui/master/install.sh)
    XUI_USERNAME=root \
    XUI_PASSWORD="$XUI_PASS" \
    "$BOT_DIR/scripts/import-inbounds.sh"
    mkdir -p /root/.config/srtunnel
    chmod 700 /root/.config/srtunnel
    XUI_PASSWORD="$XUI_PASS" python3 - <<'PY'
import json
import os
from pathlib import Path
path = Path("/root/.config/srtunnel/xui.json")
path.write_text(json.dumps({
    "username": "root",
    "password": os.environ["XUI_PASSWORD"],
    "cookie": "",
}, indent=2) + "\n")
os.chmod(path, 0o600)
PY
fi

echo "tunnel installed — 'srtunnel status' to inspect, 'srtunnel reconcile --dry-run' to check drift"
