# SRTunnel

Minimal Debian/Ubuntu installer for **SRTunnel** (Cockpit plugin + CLI + websocket + stunnel + helpers).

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

Runtime configuration and state live in `/root/.config/srtunnel/` (`config.yaml`, `xray.json`, `zivpn.json`, `udp-custom.json`, `hysteria1.json`, `hysteria2.yaml`, `copyparty.conf`, `xui.json`, `users`, `scope.json`, `traffic_totals.json`). Tracked templates remain in `configs/`.

## Cockpit
Cockpit is installed and configured at `https://<server>/cockpit/` with the **SRTunnel** menu entry.
When `-d <domain>` is used, that origin is explicitly allowed in `/etc/cockpit/cockpit.conf`; otherwise Cockpit accepts same-origin access.

## CLI
The `srtunnel` command is the backend for the Cockpit plugin and can be used directly (use `--json` for machine-readable output):
```bash
srtunnel status --json
srtunnel user list --json
srtunnel xray clients --json
srtunnel service list --json
srtunnel tuning get --json
srtunnel reconcile --dry-run
```

## Uninstall
```bash
./scripts/uninstall.sh
```
