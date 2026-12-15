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
- `-d <domain>`: Request a Let's Encrypt certificate (otherwise a self-signed certificate is generated).
- `-p <password>`: Set the `root` password for `copyparty` (and `3x-ui` / `http` inbound when `-xray` is used).
- `-xray`: Install the `3x-ui` panel and import the default inbounds.
- `-u`: Update release binaries only.

## Uninstall
```bash
./scripts/uninstall.sh
```
