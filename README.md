# SRTunnel

Minimal Debian/Ubuntu installer for **SRTunnel** (srapi + websocket + stunnel + helpers).

---
## Quick Install
As `root`:
```bash
curl -sSL https://raw.githubusercontent.com/kunshakolime/srtunnel/main/scripts/debinstall.sh | bash
```
Full install with Let's Encrypt (`-d`), `copyparty`/`3x-ui` password (`-p`), and `3x-ui` + default inbounds (`-xray`):
```bash
curl -sSL https://raw.githubusercontent.com/kunshakolime/srtunnel/main/scripts/debinstall.sh | bash -s -- -d tunnel.example.com -p changeme -xray
```
Without `-d`, a self-signed certificate is generated so TLS services can start.
Add `-p <password>` to initialize `configs/copyparty.conf` with a `root` password (otherwise it is not created).
Add `-xray` to also install `3x-ui` (root, port `57001`, `/3x-ui`) and import `configs/inbounds/` using the `-p` password for both the panel and `http` inbound.

## Uninstall
```bash
./scripts/uninstall.sh
```
