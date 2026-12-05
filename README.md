# SRTunnel

Minimal Debian/Ubuntu installer for **SRTunnel** (srapi + websocket + stunnel + helpers).

---
## Quick Install
As `root`:
```bash
curl -sSL https://raw.githubusercontent.com/kunshakolime/srtunnel/main/scripts/debinstall.sh | bash
```
Add `-d <domain>` to request a Let's Encrypt certificate (certbot standalone):
```bash
curl -sSL https://raw.githubusercontent.com/kunshakolime/srtunnel/main/scripts/debinstall.sh | bash -s -- -d tunnel.example.com
```
Without `-d`, a self-signed certificate is generated so TLS services can start.
Add `-p <password>` to initialize `configs/copyparty.conf` with an `admin` password (otherwise it is not created).

## Install Xray (3x-ui)
```bash
export XUI_NONINTERACTIVE=1 \
       XUI_USERNAME=root \
       XUI_PASSWORD=iznotdesame \
       XUI_PANEL_PORT=57001 \
       XUI_WEB_BASE_PATH=3x-ui \
       XUI_SSL_MODE=none \
       XUI_SERVER_IP=127.0.0.1
bash <(curl -Ls https://raw.githubusercontent.com/mhsanaei/3x-ui/master/install.sh)
```

## Uninstall
```bash
./scripts/uninstall.sh
```
