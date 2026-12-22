#!/opt/srtunnel/venv/bin/python
"""
app/cli.py

Scriptable entrypoint for srtunnel.

    srtunnel                     # same as `srtunnel status`
    srtunnel status [--json]
    srtunnel reconcile [--dry-run|--check] [--force] [--only NAMES] [--skip NAMES] [--json]
    srtunnel bin [--update]      # list or update release binaries
    srtunnel update              # update release binaries to latest
    srtunnel exec NAME [args]    # run one of them (not on PATH)
    srtunnel cert                # show the TLS certificate
    srtunnel cert -d DOMAIN      # obtain/renew a Let's Encrypt certificate
    srtunnel cert --selfsigned   # generate a self-signed pair if missing
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

# Release binaries — kept off PATH.
BIN_DIR = Path(os.environ.get("SRTUNNEL_BIN_DIR", "/usr/local/libexec/srtunnel"))


# ── helpers ───────────────────────────────────────────────────────────────────

def _bootstrap() -> None:
    from helpers import config, core
    core.init(config.cfg)
    core.init_store()


def _version() -> str:
    try:
        p = subprocess.run(["git", "-C", str(BASE_DIR), "rev-parse", "--short", "HEAD"],
                           stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, timeout=5)
        return p.stdout.strip() or "unknown"
    except Exception:
        return "unknown"


def _user_count() -> int | None:
    from helpers import core
    if not core.USERS_FILE.exists():
        return None
    return core.count_users()


def collect_status() -> dict:
    from helpers import monitor, reconcile, units

    ports: dict[int, set[int]] = {}
    for p in monitor.listening_ports():
        if p.get("pid"):
            ports.setdefault(p["pid"], set()).add(p["port"])

    unit_rows = []
    for name, st in units.states().items():
        unit_pids = {st["pid"]} if st.get("pid") else set()
        if st.get("pid"):
            try:
                import psutil
                proc = psutil.Process(st["pid"])
                for child in proc.children(recursive=True):
                    unit_pids.add(child.pid)
            except Exception:
                pass
        st_ports = set()
        for pid in unit_pids:
            st_ports.update(ports.get(pid, set()))
        st["ports"] = sorted(st_ports)
        unit_rows.append(st)

    drift = [
        {"path": str(a.dst), "kind": a.kind, "name": a.name, "status": a.status}
        for _, a in reconcile.plan()
        if a.status in ("create", "update", "drift")
    ]

    from helpers import core
    users_file = core.USERS_FILE
    return {
        "schema": 1,
        "version": _version(),
        "base_dir": str(BASE_DIR),
        "units": unit_rows,
        "drift": drift,
        "users": _user_count(),
        "users_bytes": users_file.stat().st_size if users_file.exists() else 0,
    }


def _print_status(s: dict) -> None:
    print(f"srtunnel {s['version']}  {s['base_dir']}")
    print(f"{'UNIT':<18}{'ACTIVE':<10}{'ENABLED':<10}{'PID':<8}PORTS")
    for u in s["units"]:
        ports = ",".join(str(p) for p in u["ports"]) or "-"
        print(f"{u['name']:<18}{u['active']:<10}{'yes' if u['enabled'] else 'no':<10}"
              f"{u['pid'] or '-':<8}{ports}")
    print()
    print(f"users: {s['users'] if s['users'] is not None else 'n/a'}   "
          f"users file: {s['users_bytes']} bytes   drift: {len(s['drift'])}")
    for d in s["drift"]:
        print(f"  {d['status']:<8}{d['path']}")


# ── commands ──────────────────────────────────────────────────────────────────

def cmd_status(args) -> int:
    s = collect_status()
    if args.json:
        print(json.dumps(s, indent=2))
    else:
        _print_status(s)
    return 0


def cmd_reconcile(args) -> int:
    from helpers import reconcile

    dry = args.dry_run or args.check
    adopted = reconcile.adopt({x.strip() for x in (args.adopt or "").split(",") if x.strip()}) if args.adopt else []
    unadopted = reconcile.unadopt({x.strip() for x in (args.unadopt or "").split(",") if x.strip()}) if args.unadopt else []
    result = reconcile.run(dry_run=dry, force=args.force,
                           only=args.only, skip=args.skip)

    result["adopted"] = adopted
    result["unadopted"] = unadopted

    if args.json:
        print(json.dumps(result, indent=2))
    else:
        if dry:
            print("reconcile (dry-run)")
        for c in result["changes"]:
            sym = {"create": "+", "update": "~", "drift": "!",
                   "missing-source": "?"}.get(c["status"], " ")
            print(f" {sym} {c['path']}  ({c['kind']})")
            if c["status"] == "drift":
                print("     live file was hand-edited — use --force to overwrite")
            if dry and c.get("diff"):
                print(c["diff"].rstrip())
        if not result["changes"]:
            print("in sync — nothing to do")
        for k, v in result["validated"].items():
            print(f" {k}: {v}")
        for k, v in result["enabled"].items():
            print(f" enable {k}: {v}")
        for n in result.get("removed", []):
            print(f" removed: {n}")
        for n in result.get("adopted", []):
            print(f" adopted (local): {n}")
        for n in result.get("unadopted", []):
            print(f" unadopted: {n}")

    if result["error"]:
        print(result["error"], file=sys.stderr)
        return 1
    if args.check and result["changes"]:
        return 1
    return 0


def cmd_version(args) -> int:
    print(_version())
    return 0


def cmd_bin(args) -> int:
    if getattr(args, "update", False):
        installer = BASE_DIR / "scripts" / "debinstall.sh"
        res = subprocess.run(["bash", str(installer), "-u"])
        return res.returncode

    print(BIN_DIR)
    if not BIN_DIR.is_dir():
        print("  (not installed — run scripts/debinstall.sh or srtunnel bin --update)", file=sys.stderr)
        return 1
    found = False
    for p in sorted(BIN_DIR.iterdir()):
        if p.is_file() and not p.name.startswith("."):
            print(f"  {p.name}")
            found = True
    if not found:
        print("  (no binaries installed — run scripts/debinstall.sh -u)", file=sys.stderr)
        return 1
    return 0


def cmd_exec(args) -> int:
    exe = BIN_DIR / args.name
    if not exe.is_file():
        print(f"{exe} not installed — run scripts/debinstall.sh", file=sys.stderr)
        return 127
    try:
        os.execv(str(exe), [args.name, *args.args])
    except OSError as e:
        print(f"cannot exec {exe}: {e}", file=sys.stderr)
        return 127


# ── shared CLI helpers ────────────────────────────────────────────────────────

def _read_password(args, *, required: bool = False) -> str | None:
    password = getattr(args, "password", None)
    if getattr(args, "password_stdin", False):
        if password is not None:
            raise ValueError("use either --password or --password-stdin")
        password = sys.stdin.read().rstrip("\r\n")
    if required and not password:
        raise ValueError("password required (use --password-stdin or --password)")
    return password


def _parse_services_arg(value: str | None):
    if value is None:
        return None
    value = value.strip()
    if not value:
        return []
    if value.lower() == "none":
        return []
    return [s.strip() for s in value.split(",") if s.strip()]


def _parse_int_list(value: str) -> list[int]:
    parts = [p for chunk in str(value).split(",") for p in chunk.split()]
    try:
        return [int(p) for p in parts]
    except ValueError:
        raise ValueError(f"invalid id list: {value!r}")


def _read_text_source(args, content_attr: str = "content", file_attr: str = "file") -> str:
    content = getattr(args, content_attr, None)
    path = getattr(args, file_attr, None)
    if content is not None and path is not None:
        raise ValueError("use either --content or --file, not both")
    if content is not None:
        return content
    if path == "-" or (path is None and file_attr == "file"):
        return sys.stdin.read()
    if path is not None:
        return Path(path).read_text()
    return sys.stdin.read()


def _parse_json_arg(raw: str, *, expect: type | None = None):
    text = raw
    if raw == "-":
        text = sys.stdin.read()
    elif raw.startswith("@"):
        text = Path(raw[1:]).read_text()
    value = json.loads(text)
    if expect is not None and not isinstance(value, expect):
        raise ValueError(f"expected JSON {expect.__name__}")
    return value


def _format_value(v) -> str:
    if isinstance(v, (dict, list)):
        return json.dumps(v, separators=(",", ":"))
    if v is None:
        return "—"
    return str(v)


def _emit(args, data, render=None, *, json_default=None) -> None:
    if getattr(args, "json", False):
        print(json.dumps(data, indent=2, default=json_default))
    elif render is not None:
        print(render(data))
    elif isinstance(data, dict):
        for k, v in data.items():
            print(f"{k}: {_format_value(v)}")
    elif isinstance(data, list):
        print(json.dumps(data, indent=2, default=json_default))
    else:
        print(data)


# ── user commands ─────────────────────────────────────────────────────────────

def cmd_user_list(args) -> int:
    from helpers import users
    rows = users.list_users()

    def render(items):
        lines = [f"{'USERNAME':<20}{'STATUS':<10}{'EXPIRES':<12}{'SERVICES':<16}{'CONNS':<6}"]
        for u in items:
            lines.append(
                f"{u['username']:<20}{u.get('status') or '-':<10}"
                f"{'-' if u.get('status') == 'Disabled' else (u.get('expires') or '-'):<12}"
                f"{','.join(u.get('services') or []) or '-':<16}"
                f"{u.get('connections', 0):<6}"
            )
        return "\n".join(lines)

    _emit(args, rows, render)
    return 0


def cmd_user_show(args) -> int:
    from helpers import users
    _emit(args, users.get_user(args.username))
    return 0


def cmd_user_add(args) -> int:
    from helpers import users
    result = users.create_user(
        args.username,
        _read_password(args),
        args.days,
        args.max_logins,
        _parse_services_arg(args.services),
    )
    _emit(args, result)
    return 0


def cmd_user_delete(args) -> int:
    from helpers import users
    _emit(args, users.delete_user(args.username))
    return 0


def cmd_user_passwd(args) -> int:
    from helpers import users
    result = users.change_password(args.username, _read_password(args))
    _emit(args, result)
    return 0


def cmd_user_expiry(args) -> int:
    from helpers import users
    if args.clear:
        if args.days is not None:
            raise ValueError("use either DAYS or --clear, not both")
        result = users.remove_expiry(args.username)
    else:
        if args.days is None:
            raise ValueError("DAYS is required unless --clear is given")
        result = users.modify_expiry(args.username, args.days, extend=args.extend)
    _emit(args, result)
    return 0


def cmd_user_maxlogins(args) -> int:
    from helpers import users
    limit = args.limit
    if limit is not None and limit <= 0:
        limit = None
    _emit(args, users.set_maxlogins(args.username, limit))
    return 0


def cmd_user_activate(args) -> int:
    from helpers import users
    _emit(args, users.set_active(args.username, True))
    return 0


def cmd_user_deactivate(args) -> int:
    from helpers import users
    _emit(args, users.set_active(args.username, False))
    return 0


def cmd_user_services(args) -> int:
    from helpers import users
    _emit(args, users.set_services(args.username, _parse_services_arg(args.services) or []))
    return 0


def cmd_user_backup(args) -> int:
    from helpers import users
    raw = users.backup_bytes()
    if args.output:
        out = Path(args.output)
        out.write_bytes(raw)
        try:
            os.chmod(out, 0o600)
        except OSError:
            pass
        if args.json:
            print(json.dumps({"status": "backed_up", "path": str(out)}, indent=2))
        else:
            print(out)
        return 0
    if args.json:
        print(json.dumps({"content": raw.decode("utf-8")}, indent=2))
    else:
        sys.stdout.write(raw.decode("utf-8"))
    return 0


def _read_backup_text(file_arg: str | None) -> str:
    raw = sys.stdin.buffer.read() if file_arg in (None, "-") else Path(file_arg).read_bytes()
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError("Invalid users file")


def cmd_user_restore(args) -> int:
    from helpers import users
    _emit(args, users.restore_users_text(_read_backup_text(args.file)))
    return 0


def cmd_user_merge(args) -> int:
    from helpers import users
    _emit(args, users.merge_users_text(_read_backup_text(args.file)))
    return 0


# ── service commands ──────────────────────────────────────────────────────────

def cmd_service_list(args) -> int:
    from helpers import services
    result = services.list_services()

    def render(data):
        lines = [f"{'SERVICE':<18}{'ENABLED':<10}{'RUNNING'}"]
        for s in data["services"]:
            lines.append(f"{s['name']:<18}{s['status']:<10}{'yes' if s['running'] else 'no'}")
        return "\n".join(lines)

    _emit(args, result, render)
    return 0


def cmd_service_logs(args) -> int:
    from helpers import services
    result = services.service_logs(args.name, args.lines)
    _emit(args, result, lambda d: "\n".join(d["log"]))
    return 0


def cmd_service_spawn(args) -> int:
    from helpers import services
    _emit(args, services.spawn_services())
    return 0


def _service_action(action: str):
    def run(args) -> int:
        from helpers import services
        if action == "start":
            result = services.start_service(args.name)
        elif action == "stop":
            result = services.stop_service(args.name)
        elif action == "restart":
            result = services.restart_service(args.name)
        elif action == "reload":
            result = services.reload_service(args.name)
        else:
            result = services.set_service_status(args.name, action)
        _emit(args, result)
        return 0
    return run


def cmd_service_unit(args) -> int:
    from helpers import services
    result = services.get_service_unit(args.name)
    _emit(args, result, lambda d: d["content"])
    return 0


def cmd_service_edit(args) -> int:
    from helpers import services
    content = _read_text_source(args)
    result = services.update_service_unit(args.name, content, apply=not args.no_apply)
    _emit(args, result)
    return 0


# ── xray commands ─────────────────────────────────────────────────────────────

def cmd_xray_login(args) -> int:
    from helpers import xray
    result = xray.login_and_store(args.username, _read_password(args, required=True))
    _emit(args, result)
    return 0


def cmd_xray_clients(args) -> int:
    from helpers import xray
    _emit(args, xray.list_clients())
    return 0


def _xray_expiry(expiry_time: int, delayed_days: int | None) -> int:
    if delayed_days is not None:
        days = max(0, int(delayed_days))
        return -86400000 * days if days > 0 else 0
    return int(expiry_time or 0)


def cmd_xray_add(args) -> int:
    from helpers import xray
    data = {
        "email": args.email,
        "totalGB": int(round(args.total_gb * 1073741824)) if args.total_gb else 0,
        "expiryTime": _xray_expiry(args.expiry_time, args.delayed_days),
        "limitIp": args.limit_ip,
        "limitHwid": args.limit_hwid,
        "comment": args.comment,
        "enable": not args.disabled,
        "flow": args.flow,
        "subId": args.sub_id,
        "tgId": args.tg_id,
        "group": args.group,
        "reset": args.reset_days,
        "resetDay": args.reset_day,
        "resetWeekday": args.reset_weekday,
        "resetMax": args.reset_max,
        "trafficReset": args.traffic_reset,
        "trafficResetDay": args.traffic_reset_day,
        "inboundIds": _parse_int_list(args.inbounds),
    }
    if args.uuid:
        data["id"] = args.uuid
        data["uuid"] = args.uuid
    if args.password:
        data["password"] = args.password
    if args.auth:
        data["auth"] = args.auth
    if args.security:
        data["security"] = args.security
    _emit(args, xray.create_client(data))
    return 0


def cmd_xray_edit(args) -> int:
    from helpers import xray
    data = {}
    if args.total_gb is not None:
        data["totalGB"] = int(round(args.total_gb * 1073741824))
    for attr, key in (
        ("new_email", "email"),
        ("expiry_time", "expiryTime"),
        ("limit_ip", "limitIp"),
        ("limit_hwid", "limitHwid"),
        ("comment", "comment"),
        ("flow", "flow"),
        ("sub_id", "subId"),
        ("tg_id", "tgId"),
        ("group", "group"),
        ("reset_days", "reset"),
        ("reset_day", "resetDay"),
        ("reset_weekday", "resetWeekday"),
        ("reset_max", "resetMax"),
        ("traffic_reset", "trafficReset"),
        ("traffic_reset_day", "trafficResetDay"),
        ("security", "security"),
        ("enable", "enable"),
    ):
        value = getattr(args, attr)
        if value is not None:
            data[key] = value
    if args.delayed_days is not None:
        data["expiryTime"] = _xray_expiry(0, args.delayed_days)
    if args.uuid is not None:
        data["id"] = args.uuid
        data["uuid"] = args.uuid
    if args.password is not None:
        data["password"] = args.password
    if args.auth is not None:
        data["auth"] = args.auth
    if not data:
        raise ValueError("no changes given")
    _emit(args, xray.update_client(args.email, data))
    return 0


def cmd_xray_delete(args) -> int:
    from helpers import xray
    _emit(args, xray.delete_client(args.email))
    return 0


def cmd_xray_enable(args) -> int:
    from helpers import xray
    _emit(args, xray.set_client_enabled(args.email, True))
    return 0


def cmd_xray_disable(args) -> int:
    from helpers import xray
    _emit(args, xray.set_client_enabled(args.email, False))
    return 0


def cmd_xray_reset(args) -> int:
    from helpers import xray
    _emit(args, xray.reset_client(args.email))
    return 0


def cmd_xray_inbounds(args) -> int:
    from helpers import xray
    _emit(args, xray.update_client_inbounds(args.email, _parse_int_list(args.inbound_ids)))
    return 0


def cmd_xray_links(args) -> int:
    from helpers import xray
    _emit(args, {"links": xray.get_client_links(args.email)})
    return 0


def cmd_xray_context(args) -> int:
    from helpers import links
    _emit(args, links.get_xray_context(args.email))
    return 0


def cmd_xray_templates(args) -> int:
    from helpers import links
    _emit(args, {"templates": links.load_templates("xray")})
    return 0


def cmd_xray_template_save(args) -> int:
    from helpers import links
    raw = sys.stdin.read()
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError as e:
        raise ValueError(f"Invalid template JSON: {e}")
    if not isinstance(payload, dict):
        raise ValueError("Template must be a JSON object")
    _emit(args, links.save_template(payload, "xray"))
    return 0


def cmd_xray_template_delete(args) -> int:
    from helpers import links
    templates = links.delete_template(args.id, "xray")
    _emit(args, {"deleted": args.id, "templates": templates})
    return 0


def cmd_ssh_context(args) -> int:
    from helpers import links
    _emit(args, links.get_ssh_context(args.username))
    return 0


# ── tuning commands ───────────────────────────────────────────────────────────

def cmd_tuning_get(args) -> int:
    from helpers import tuning
    _emit(args, tuning.get_kernel_tuning())
    return 0


def cmd_tuning_set(args) -> int:
    from helpers import tuning
    data: dict = {}
    if args.rmem_max is not None or args.wmem_max is not None:
        sysctl = {}
        if args.rmem_max is not None:
            sysctl["rmem_max"] = args.rmem_max
        if args.wmem_max is not None:
            sysctl["wmem_max"] = args.wmem_max
        data["sysctl"] = sysctl

    routing = {}
    if args.routing_enabled is not None:
        routing["enabled"] = args.routing_enabled
    if args.routing_interface is not None:
        routing["interface"] = args.routing_interface
    if args.rules is not None:
        rules = _parse_json_arg(args.rules, expect=list)
        routing["rules"] = rules
    if routing:
        data["routing"] = routing

    if not data:
        raise ValueError("no tuning changes given")
    _emit(args, tuning.update_kernel_tuning(data))
    return 0


# ── system / traffic commands ─────────────────────────────────────────────────

def cmd_system_info(args) -> int:
    from helpers import system
    _emit(args, system.get_system_info())
    return 0


def cmd_ports(args) -> int:
    from helpers import system
    _emit(args, system.get_ports())
    return 0


def cmd_ssh_users(args) -> int:
    from helpers import system
    _emit(args, system.get_ssh_users())
    return 0


def cmd_traffic(args) -> int:
    from helpers import system
    _emit(args, system.get_all_traffic())
    return 0


def cmd_speedtest(args) -> int:
    from helpers import system
    _emit(args, system.run_speedtest())
    return 0


def cmd_scope_get(args) -> int:
    from helpers import state
    _emit(args, state.load_scope())
    return 0


def cmd_scope_set(args) -> int:
    from helpers import state
    if args.data is None:
        payload = json.loads(sys.stdin.read())
    else:
        payload = _parse_json_arg(args.data)
    if not isinstance(payload, dict):
        raise ValueError("scope must be a JSON object")
    state.save_scope(payload)
    _emit(args, {"status": "saved"})
    return 0


def cmd_cert(args) -> int:
    from helpers import certs

    if args.selfsigned:
        ok, msg = certs.self_signed(args.domain, force=args.force)
        print(msg, file=sys.stdout if ok else sys.stderr)
        return 0 if ok else 1

    if args.domain:
        ok, msg = certs.issue(args.domain, force=args.force)
        print(msg)
        return 0 if ok else 1

    info = certs.describe()
    if args.json:
        print(json.dumps(info, indent=2))
        return 0 if info["present"] else 1
    if not info["present"]:
        print(f"no certificate at {info['cert']} — run "
              f"`srtunnel cert --selfsigned` or `srtunnel cert -d DOMAIN`",
              file=sys.stderr)
        return 1

    print(info["cert"] + (f" -> {info['link']}" if info.get("link") else ""))
    print(f"  subject  {info.get('subject', '?')}")
    print(f"  issuer   {info.get('issuer', '?')}")
    days = info.get("days_left")
    print(f"  expires  {info.get('notAfter', '?')}"
          + (f"  ({days} days)" if days is not None else ""))
    print(f"  key      {info['key']}")
    return 0


# ── entrypoint ────────────────────────────────────────────────────────────────

def _add_json(parser) -> None:
    parser.add_argument("--json", action="store_true")


def _add_password_args(parser) -> None:
    parser.add_argument("--password", default=None, help="password (prefer --password-stdin)")
    parser.add_argument("--password-stdin", action="store_true",
                        help="read the password from stdin")


def _add_xray_client_commands(sub, *, include_list: bool) -> None:
    if include_list:
        p = sub.add_parser("list", help="list clients, online clients and inbounds")
        _add_json(p)
        p.set_defaults(func=cmd_xray_clients)

    p = sub.add_parser("add", help="create a client")
    p.add_argument("email")
    p.add_argument("--inbounds", required=True, help="comma-separated inbound ids")
    p.add_argument("--total-gb", type=float, default=0, help="traffic limit in GB (0 = unlimited)")
    p.add_argument("--expiry-time", type=int, default=0, help="expiry unix timestamp in ms")
    p.add_argument("--delayed-days", type=int, default=None, help="expiry starts N days after first use")
    p.add_argument("--limit-ip", type=int, default=0)
    p.add_argument("--limit-hwid", type=int, default=0)
    p.add_argument("--comment", default="")
    p.add_argument("--flow", default="")
    p.add_argument("--sub-id", default="")
    p.add_argument("--tg-id", type=int, default=0)
    p.add_argument("--group", default="")
    p.add_argument("--reset-days", type=int, default=0, help="auto-renew every N days")
    p.add_argument("--reset-day", type=int, default=0, help="monthly renewal day (1-31)")
    p.add_argument("--reset-weekday", type=int, default=0, help="weekly renewal weekday (1-7)")
    p.add_argument("--reset-max", type=int, default=0, help="max auto-renewals (0 = unlimited)")
    p.add_argument("--traffic-reset", choices=["never", "hourly", "daily", "weekly", "monthly"], default="never")
    p.add_argument("--traffic-reset-day", type=int, default=1, help="monthly traffic reset day (1-31)")
    p.add_argument("--uuid", default="", help="client UUID/ID (vless/vmess)")
    p.add_argument("--password", default="", help="client password (trojan/shadowsocks)")
    p.add_argument("--auth", default="", help="client auth (hysteria)")
    p.add_argument("--security", default="", help="VMess security method")
    p.add_argument("--disabled", action="store_true", help="create disabled")
    _add_json(p)
    p.set_defaults(func=cmd_xray_add)

    p = sub.add_parser("edit", help="update a client")
    p.add_argument("email")
    p.add_argument("--email", dest="new_email", default=None, help="rename client email")
    p.add_argument("--total-gb", type=float, default=None, help="traffic limit in GB (0 = unlimited)")
    p.add_argument("--expiry-time", type=int, default=None)
    p.add_argument("--delayed-days", type=int, default=None, help="expiry starts N days after first use")
    p.add_argument("--limit-ip", type=int, default=None)
    p.add_argument("--limit-hwid", type=int, default=None)
    p.add_argument("--comment", default=None)
    p.add_argument("--flow", default=None)
    p.add_argument("--sub-id", default=None)
    p.add_argument("--tg-id", type=int, default=None)
    p.add_argument("--group", default=None)
    p.add_argument("--reset-days", type=int, default=None, help="auto-renew every N days")
    p.add_argument("--reset-day", type=int, default=None, help="monthly renewal day (1-31)")
    p.add_argument("--reset-weekday", type=int, default=None, help="weekly renewal weekday (1-7)")
    p.add_argument("--reset-max", type=int, default=None, help="max auto-renewals (0 = unlimited)")
    p.add_argument("--traffic-reset", choices=["never", "hourly", "daily", "weekly", "monthly"], default=None)
    p.add_argument("--traffic-reset-day", type=int, default=None, help="monthly traffic reset day (1-31)")
    p.add_argument("--uuid", default=None, help="client UUID/ID (vless/vmess)")
    p.add_argument("--password", default=None, help="client password (trojan/shadowsocks)")
    p.add_argument("--auth", default=None, help="client auth (hysteria)")
    p.add_argument("--security", default=None, help="VMess security method")
    enable = p.add_mutually_exclusive_group()
    enable.add_argument("--enable", dest="enable", action="store_const", const=True, default=None)
    enable.add_argument("--disable", dest="enable", action="store_const", const=False, default=None)
    _add_json(p)
    p.set_defaults(func=cmd_xray_edit)

    for name, help_text, fn in (
        ("delete", "delete a client", cmd_xray_delete),
        ("enable", "enable a client", cmd_xray_enable),
        ("disable", "disable a client", cmd_xray_disable),
        ("reset", "reset client traffic", cmd_xray_reset),
        ("links", "show client connection links", cmd_xray_links),
    ):
        p = sub.add_parser(name, help=help_text)
        p.add_argument("email")
        _add_json(p)
        p.set_defaults(func=fn)

    p = sub.add_parser("inbounds", help="set a client's inbounds")
    p.add_argument("email")
    p.add_argument("inbound_ids", help="comma-separated inbound ids")
    _add_json(p)
    p.set_defaults(func=cmd_xray_inbounds)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="srtunnel",
        description="srtunnel — scriptable status and system reconciliation",
    )
    sub = parser.add_subparsers(dest="cmd")

    p = sub.add_parser("status", help="show units, ports, users and config drift")
    _add_json(p)
    p.set_defaults(func=cmd_status)

    p = sub.add_parser("reconcile", help="render templates into system paths")
    p.add_argument("--dry-run", action="store_true", help="show changes without writing")
    p.add_argument("--check", action="store_true", help="dry-run; exit 1 if anything would change")
    p.add_argument("--force", action="store_true", help="overwrite hand-edited live files")
    p.add_argument("--only", default=None, help="comma list: units,nginx-srtunnel,nginx-ws,stunnel,cockpit,sshd,sysctl")
    p.add_argument("--skip", default=None, help="comma list of the same names to skip")
    p.add_argument("--adopt", default=None, help="pin targets as local (never overwrite)")
    p.add_argument("--unadopt", default=None, help="remove a local pin")
    _add_json(p)
    p.set_defaults(func=cmd_reconcile)

    # ── user ─────────────────────────────────────────────────────────────────
    user = sub.add_parser("user", help="manage tunnel users")
    usub = user.add_subparsers(dest="user_cmd", required=True)

    p = usub.add_parser("list", help="list users with status/traffic")
    _add_json(p)
    p.set_defaults(func=cmd_user_list)

    p = usub.add_parser("show", help="show one user")
    p.add_argument("username")
    _add_json(p)
    p.set_defaults(func=cmd_user_show)

    p = usub.add_parser("add", help="create a user")
    p.add_argument("username")
    _add_password_args(p)
    p.add_argument("--days", type=int, default=None)
    p.add_argument("--max-logins", type=int, default=None)
    p.add_argument("--services", default=None, help="comma list: ssh,zivpn or none")
    _add_json(p)
    p.set_defaults(func=cmd_user_add)

    p = usub.add_parser("delete", help="delete a user")
    p.add_argument("username")
    _add_json(p)
    p.set_defaults(func=cmd_user_delete)

    p = usub.add_parser("passwd", help="change or generate a user password")
    p.add_argument("username")
    _add_password_args(p)
    _add_json(p)
    p.set_defaults(func=cmd_user_passwd)

    p = usub.add_parser("expiry", help="set, extend or clear user expiry")
    p.add_argument("username")
    p.add_argument("days", nargs="?", type=int, default=None)
    p.add_argument("--extend", action="store_true")
    p.add_argument("--clear", action="store_true", help="remove expiry")
    _add_json(p)
    p.set_defaults(func=cmd_user_expiry)

    p = usub.add_parser("maxlogins", help="set or clear max concurrent logins")
    p.add_argument("username")
    p.add_argument("limit", nargs="?", type=int, default=None,
                   help="limit; omit or 0 to clear")
    _add_json(p)
    p.set_defaults(func=cmd_user_maxlogins)

    for name, help_text, fn in (
        ("activate", "enable user / clear expiry", cmd_user_activate),
        ("deactivate", "disable user (set expiry sentinel)", cmd_user_deactivate),
    ):
        p = usub.add_parser(name, help=help_text)
        p.add_argument("username")
        _add_json(p)
        p.set_defaults(func=fn)

    p = usub.add_parser("services", help="set user services")
    p.add_argument("username")
    p.add_argument("services", help="comma list: ssh,zivpn or none")
    _add_json(p)
    p.set_defaults(func=cmd_user_services)

    p = usub.add_parser("backup", help="export the users file")
    p.add_argument("-o", "--output", default=None, help="write to a file instead of stdout")
    _add_json(p)
    p.set_defaults(func=cmd_user_backup)

    for name, help_text, fn in (
        ("restore", "replace users from a backup", cmd_user_restore),
        ("merge", "merge users from a backup", cmd_user_merge),
    ):
        p = usub.add_parser(name, help=help_text)
        p.add_argument("file", nargs="?", default=None, help="backup file, or - / omitted for stdin")
        _add_json(p)
        p.set_defaults(func=fn)

    # ── xray ─────────────────────────────────────────────────────────────────
    xray = sub.add_parser("xray", help="manage 3x-ui / Xray clients")
    xsub = xray.add_subparsers(dest="xray_cmd", required=True)

    p = xsub.add_parser("login", help="validate and store 3x-ui credentials")
    p.add_argument("--username", required=True)
    _add_password_args(p)
    _add_json(p)
    p.set_defaults(func=cmd_xray_login)

    clients = xsub.add_parser("clients", help="list or manage Xray clients")
    _add_json(clients)
    clients.set_defaults(func=cmd_xray_clients)
    csub = clients.add_subparsers(dest="xray_clients_cmd")
    _add_xray_client_commands(csub, include_list=True)

    _add_xray_client_commands(xsub, include_list=False)

    p = xsub.add_parser("context", help="show client fields and URI templates for share links")
    p.add_argument("email")
    _add_json(p)
    p.set_defaults(func=cmd_xray_context)

    p = xsub.add_parser("templates", help="show share-link URI templates")
    _add_json(p)
    p.set_defaults(func=cmd_xray_templates)

    p = xsub.add_parser("template-save", help="add or update a custom share-link template (JSON on stdin)")
    _add_json(p)
    p.set_defaults(func=cmd_xray_template_save)

    p = xsub.add_parser("template-delete", help="delete a custom share-link template")
    p.add_argument("id")
    _add_json(p)
    p.set_defaults(func=cmd_xray_template_delete)

    # ── ssh ──────────────────────────────────────────────────────────────────
    ssh_p = sub.add_parser("ssh", help="SSH share-link helpers")
    sshsub = ssh_p.add_subparsers(dest="ssh_cmd", required=True)
    p = sshsub.add_parser("context", help="show SSH link fields, templates and ports")
    p.add_argument("username")
    _add_json(p)
    p.set_defaults(func=cmd_ssh_context)

    # ── service ──────────────────────────────────────────────────────────────
    service = sub.add_parser("service", help="manage srtunnel systemd units")
    ssub = service.add_subparsers(dest="service_cmd", required=True)

    p = ssub.add_parser("list", help="list managed units and state")
    _add_json(p)
    p.set_defaults(func=cmd_service_list)

    p = ssub.add_parser("logs", help="show recent unit logs")
    p.add_argument("name")
    p.add_argument("-n", "--lines", type=int, default=20)
    _add_json(p)
    p.set_defaults(func=cmd_service_logs)

    p = ssub.add_parser("spawn", help="start every enabled unit")
    _add_json(p)
    p.set_defaults(func=cmd_service_spawn)

    for action_name in ("start", "stop", "restart", "reload", "enable", "disable"):
        p = ssub.add_parser(action_name, help=f"{action_name} a managed unit")
        p.add_argument("name")
        _add_json(p)
        p.set_defaults(func=_service_action(action_name))

    p = ssub.add_parser("unit", help="show a managed unit template")
    p.add_argument("name")
    _add_json(p)
    p.set_defaults(func=cmd_service_unit)

    p = ssub.add_parser("edit", help="edit a unit template and reconcile it")
    p.add_argument("name")
    p.add_argument("--content", default=None, help="unit content")
    p.add_argument("--file", default=None, help="read content from file (- for stdin)")
    p.add_argument("--no-apply", action="store_true", help="save without reconciling")
    _add_json(p)
    p.set_defaults(func=cmd_service_edit)

    # ── tuning ───────────────────────────────────────────────────────────────
    tuning_p = sub.add_parser("tuning", help="sysctl buffers and nftables routing")
    tsub = tuning_p.add_subparsers(dest="tuning_cmd", required=True)

    p = tsub.add_parser("get", help="show current tuning config")
    _add_json(p)
    p.set_defaults(func=cmd_tuning_get)

    p = tsub.add_parser("set", help="update tuning config and reconcile")
    p.add_argument("--rmem-max", default=None)
    p.add_argument("--wmem-max", default=None)
    enabled = p.add_mutually_exclusive_group()
    enabled.add_argument("--routing-enabled", dest="routing_enabled",
                         action="store_const", const=True, default=None)
    enabled.add_argument("--routing-disabled", dest="routing_enabled",
                         action="store_const", const=False, default=None)
    p.add_argument("--routing-interface", default=None)
    p.add_argument("--rules", default=None, help="JSON list, @file, or - for stdin")
    _add_json(p)
    p.set_defaults(func=cmd_tuning_set)

    # ── system / traffic ─────────────────────────────────────────────────────
    for name, help_text, fn in (
        ("system", "show system stats and public IP", cmd_system_info),
        ("ports", "show listening ports", cmd_ports),
        ("ssh-users", "show logged-in users", cmd_ssh_users),
        ("traffic", "show per-user traffic totals", cmd_traffic),
        ("speedtest", "run a speedtest", cmd_speedtest),
    ):
        p = sub.add_parser(name, help=help_text)
        _add_json(p)
        p.set_defaults(func=fn)

    scope = sub.add_parser("scope", help="show or update scope limits")
    scsub = scope.add_subparsers(dest="scope_cmd", required=True)
    p = scsub.add_parser("get", help="show scope limits")
    _add_json(p)
    p.set_defaults(func=cmd_scope_get)
    p = scsub.add_parser("set", help="replace scope limits from JSON")
    p.add_argument("data", nargs="?", default=None, help="JSON object, @file, or - for stdin")
    _add_json(p)
    p.set_defaults(func=cmd_scope_set)

    # ── existing commands ────────────────────────────────────────────────────
    p = sub.add_parser("bin", help="list or update installed release binaries")
    p.add_argument("-u", "--update", action="store_true",
                   help="download latest binaries from GitHub release")
    p.set_defaults(func=cmd_bin)

    p = sub.add_parser("update", help="update release binaries to latest")
    p.set_defaults(func=lambda args: subprocess.run(["bash", str(BASE_DIR / "scripts" / "debinstall.sh"), "-u"]).returncode)

    p = sub.add_parser("exec", help="run an installed binary: srtunnel exec NAME [args]")
    p.add_argument("name")
    p.add_argument("args", nargs=argparse.REMAINDER)
    p.set_defaults(func=cmd_exec)

    p = sub.add_parser("cert", help="show or obtain the TLS certificate")
    p.add_argument("-d", "--domain", help="Let's Encrypt domain (or CN for --selfsigned)")
    p.add_argument("--selfsigned", action="store_true",
                   help="generate a self-signed pair if missing")
    p.add_argument("--force", action="store_true",
                   help="ignore the renewal window / replace the existing pair")
    _add_json(p)
    p.set_defaults(func=cmd_cert)

    p = sub.add_parser("version", help="print the deployed commit")
    p.set_defaults(func=cmd_version)

    args = parser.parse_args(argv)
    if not getattr(args, "func", None):
        args = parser.parse_args(["status"])
    try:
        if args.cmd not in ("version", "bin", "update", "exec", "cert"):
            _bootstrap()
        return args.func(args)
    except Exception as exc:
        from helpers import services as _services, system as _system, tuning as _tuning
        from helpers import users as _users, xray as _xray, xui as _xui
        expected = (
            _users.UserError,
            _services.ServiceError,
            _system.SystemError,
            _tuning.TuningError,
            _xray.XrayValidationError,
            _xui.XuiError,
            ValueError,
        )
        if isinstance(exc, expected):
            if getattr(args, "json", False):
                code = "login_required" if isinstance(exc, _xui.XuiLoginRequired) else "error"
                print(json.dumps({"error": str(exc), "code": code}), file=sys.stderr)
            else:
                print(str(exc), file=sys.stderr)
            return 1
        raise


if __name__ == "__main__":
    sys.exit(main())
