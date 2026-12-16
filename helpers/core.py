import datetime
import logging
import os
import random
import string
from pathlib import Path

from helpers import ssh, zivpn

logger = logging.getLogger(__name__)

# ── Config (set once by the host app) ────────────────────────────────────────

cfg = {}

ALL_SERVICES = {"ssh", "zivpn"}

CONFIG_DIR = Path(os.environ.get("SRTUNNEL_CONFIG_DIR", "/root/.config/srtunnel"))
USERS_FILE = CONFIG_DIR / "users"

def init(config: dict):
    """Call this once at startup with the loaded config dict."""
    cfg.update(config)

def _c(key, default=None):
    return cfg.get(key, default)


# ── Users file ────────────────────────────────────────────────────────────────

def _ensure_dir():
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(CONFIG_DIR, 0o700)
    except OSError:
        pass


def _read_users() -> dict[str, str]:
    users: dict[str, str] = {}
    try:
        text = USERS_FILE.read_text()
    except FileNotFoundError:
        return users
    except Exception as e:
        logger.error("read users file: %s", e)
        return users
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if ":" not in line:
            continue
        username, password = line.split(":", 1)
        username = username.strip()
        if username:
            users[username] = password
    return users


def _write_users(users: dict[str, str]) -> bool:
    try:
        _ensure_dir()
        content = "".join(f"{u}:{p}\n" for u, p in users.items())
        tmp = USERS_FILE.with_name(USERS_FILE.name + ".tmp")
        tmp.write_text(content)
        os.chmod(tmp, 0o600)
        os.replace(tmp, USERS_FILE)
        return True
    except Exception as e:
        logger.error("write users file: %s", e)
        return False


def parse_users_text(text: str) -> dict[str, str]:
    """Parse an uploaded users file (`username:password` per line)."""
    users: dict[str, str] = {}
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if ":" not in line:
            raise ValueError(f"line {lineno}: expected username:password")
        username, password = line.split(":", 1)
        username = username.strip()
        if not username or not password:
            raise ValueError(f"line {lineno}: empty username or password")
        if ":" in password or "\n" in password or "\r" in password:
            raise ValueError(f"line {lineno}: invalid password")
        if username.lower() == "root":
            raise ValueError(f"line {lineno}: root user is not allowed")
        users[username] = password
    return users


def init_store():
    """Ensure the config directory and users file exist."""
    _ensure_dir()
    if not USERS_FILE.exists():
        _write_users({})


# ── Service helpers ───────────────────────────────────────────────────────────

def _parse_services(services) -> set[str]:
    """Normalise a list/set/str of service names. None or '' means all services."""
    if services is None:
        return set(ALL_SERVICES)
    if isinstance(services, str):
        parts = {s.strip().lower() for s in services.split(",") if s.strip()}
        if not parts:
            return set(ALL_SERVICES)
    else:
        parts = {str(s).strip().lower() for s in services if str(s).strip()}
    return parts & ALL_SERVICES


def _zivpn_path():
    return _c("CONFIG_FILE", str(CONFIG_DIR / "zivpn.json"))


def _zivpn_passwords() -> set[str]:
    data = zivpn.read(_zivpn_path())
    return set((data.get("auth") or {}).get("config") or [])


def _zivpn_has(password) -> bool:
    return bool(password) and password in _zivpn_passwords()


def _zivpn_add(password):
    if not password:
        return
    pws = _zivpn_passwords()
    if password not in pws:
        pws.add(password)
        zivpn.set_passwords(_zivpn_path(), list(pws), _c("DEFAULT_PASSWORD", "123"))


def _zivpn_remove(password):
    if not password:
        return
    pws = _zivpn_passwords()
    if password in pws:
        pws.discard(password)
        zivpn.set_passwords(_zivpn_path(), list(pws), _c("DEFAULT_PASSWORD", "123"))


def _zivpn_replace(old, new):
    if not old or not new or old == new:
        return
    pws = _zivpn_passwords()
    if old in pws:
        pws.discard(old)
        pws.add(new)
        zivpn.set_passwords(_zivpn_path(), list(pws), _c("DEFAULT_PASSWORD", "123"))


# ── Sync ──────────────────────────────────────────────────────────────────────

def sync():
    """Reconcile state; Linux enforces expiry, so this only reports counts."""
    users = _read_users()
    ssh_count = sum(1 for u in users if ssh.user_exists(u))
    zivpn_count = sum(1 for p in users.values() if _zivpn_has(p))
    return {
        "success":       True,
        "deleted_count": 0,
        "ssh_count":     ssh_count,
        "zivpn_count":   zivpn_count,
    }


def _auto_sync(fn):
    def wrapper(*args, **kwargs):
        result = fn(*args, **kwargs)
        sync()
        return result
    return wrapper


# ── Helpers ───────────────────────────────────────────────────────────────────

def gen_password(length=5):
    chars = string.ascii_letters + string.digits
    existing = set(_read_users().values())
    while True:
        pwd = "".join(random.choice(chars) for _ in range(length))
        if pwd not in existing:
            return pwd


def _valid_username(username) -> bool:
    return bool(username) and not any(c in username for c in ":\r\n")


def _valid_password(password) -> bool:
    return bool(password) and not any(c in password for c in ":\r\n")


def _is_expired(expiry) -> bool:
    if not expiry:
        return False
    try:
        return datetime.date.today() >= datetime.date.fromisoformat(expiry[:10])
    except Exception:
        return False


def _build_user(username, password):
    linux = ssh.user_exists(username)
    expiry = ssh.get_expiry(username) if linux else None
    max_logins = ssh.get_maxlogins(username) if linux else None
    shell = ssh.get_shell(username) if linux else None
    services = []
    if linux:
        services.append("ssh")
    if _zivpn_has(password):
        services.append("zivpn")
    return dict(
        username=username,
        password=password,
        expires=expiry,
        max_logins=max_logins,
        services=sorted(services),
        shell=shell,
        status="Expired" if _is_expired(expiry) else "Active",
    )


# ── User CRUD ─────────────────────────────────────────────────────────────────

@_auto_sync
def add_user(username, password=None, days=None, max_logins=None, services=None):
    """
    Create a user, write username:password to the users file, and provision
    the requested services.
    """
    if username.lower() == 'root':
        return False, None, None, False, "root_forbidden"
    if not _valid_username(username):
        return False, None, None, False, "invalid_input"

    users = _read_users()
    if username in users:
        return False, None, None, False, "username_exists"

    svc_set = _parse_services(services)
    if "ssh" in svc_set and ssh.user_exists(username):
        return False, None, None, False, "ssh_user_exists"

    if password is None:
        password = gen_password()
    else:
        if not _valid_password(password):
            return False, None, None, False, "invalid_input"
        if password in users.values():
            return False, None, None, False, "password_exists"

    expires = None
    if days and "ssh" in svc_set:
        expires = (datetime.date.today() + datetime.timedelta(days=days)).isoformat()

    users[username] = password
    if not _write_users(users):
        return False, None, None, False, "write_failed"

    sys_created = False
    if "ssh" in svc_set:
        sys_created = ssh.create_user(username, password, max_logins)
        if not sys_created:
            del users[username]
            _write_users(users)
            return False, None, None, False, "ssh_create_failed"
        if expires:
            ssh.set_expiry(username, expires)

    if "zivpn" in svc_set:
        _zivpn_add(password)

    return True, password, expires, sys_created, None


@_auto_sync
def delete_user(username):
    users = _read_users()
    if username not in users and not ssh.user_exists(username):
        return False
    password = users.pop(username, None)
    if password is not None:
        _write_users(users)
    if ssh.user_exists(username):
        ssh.delete_user(username)
    if password:
        _zivpn_remove(password)
    return True


def get_users(filter_status=None):
    users = _read_users()
    result = []
    for username, password in reversed(list(users.items())):
        u = _build_user(username, password)
        if filter_status and u["status"] != filter_status:
            continue
        result.append(u)
    return result


def get_user(username):
    users = _read_users()
    if username not in users:
        return None
    return _build_user(username, users[username])


def count_users() -> int:
    return len(_read_users())


@_auto_sync
def set_services(username, services):
    users = _read_users()
    if username not in users:
        return False
    password = users[username]
    svc_set = _parse_services(services)

    if "ssh" in svc_set:
        if not ssh.user_exists(username):
            if not ssh.create_user(username, password):
                return False
    else:
        if ssh.user_exists(username):
            ssh.delete_user(username)

    if "zivpn" in svc_set:
        _zivpn_add(password)
    else:
        _zivpn_remove(password)
    return True


@_auto_sync
def change_password(username, new_password=None):
    users = _read_users()
    if username not in users:
        return False, None, None
    old = users[username]
    if new_password is None:
        new_password = gen_password()
    else:
        if not _valid_password(new_password):
            return False, None, "invalid_password"
        if any(p == new_password and u != username for u, p in users.items()):
            return False, None, "password_exists"

    if ssh.user_exists(username):
        ssh.update_password(username, new_password)
    users[username] = new_password
    if not _write_users(users):
        return False, None, "write_failed"
    _zivpn_replace(old, new_password)
    return True, old, new_password


@_auto_sync
def set_expiry(username, expires_at):
    users = _read_users()
    if username not in users:
        return False
    if ssh.user_exists(username):
        return ssh.set_expiry(username, expires_at)
    return True


@_auto_sync
def modify_expiry(username, days, extend=False):
    users = _read_users()
    if username not in users:
        return False, None
    if not ssh.user_exists(username):
        return False, None
    if extend:
        cur = ssh.get_expiry(username)
        base = datetime.date.fromisoformat(cur) if cur else datetime.date.today()
    else:
        base = datetime.date.today()
    new_exp = (base + datetime.timedelta(days=days)).isoformat()
    if not ssh.set_expiry(username, new_exp):
        return False, None
    return True, new_exp


@_auto_sync
def set_active(username, active):
    expires = None if active else (datetime.date.today() - datetime.timedelta(days=1)).isoformat()
    return set_expiry(username, expires)


@_auto_sync
def set_maxlogins(username, limit=None):
    if limit is not None and limit <= 0:
        return False
    users = _read_users()
    if username not in users:
        return False
    if ssh.user_exists(username):
        ssh.set_maxlogins(username, limit)
    return True


def restore_users(new_users: dict[str, str]):
    """Replace the users file and reconcile Linux/zivpn accounts."""
    old = _read_users()
    if not _write_users(new_users):
        return False

    for username, password in old.items():
        if username not in new_users:
            if ssh.user_exists(username):
                ssh.delete_user(username)
            _zivpn_remove(password)

    for username, password in new_users.items():
        old_pw = old.get(username)
        if ssh.user_exists(username):
            if old_pw != password:
                ssh.update_password(username, password)
        else:
            ssh.create_user(username, password)
        if old_pw is not None and old_pw != password:
            _zivpn_replace(old_pw, password)
        elif old_pw is None:
            _zivpn_add(password)

    sync()
    return True


def merge_users(extra_users: dict[str, str]):
    """Merge username:password entries into the users file."""
    users = _read_users()
    old = dict(users)
    for username, password in extra_users.items():
        old_pw = users.get(username)
        users[username] = password
        if old_pw is not None:
            if old_pw == password:
                continue
            if ssh.user_exists(username):
                ssh.update_password(username, password)
            _zivpn_replace(old_pw, password)
        else:
            if ssh.user_exists(username):
                ssh.update_password(username, password)
            else:
                ssh.create_user(username, password)
            _zivpn_add(password)
    if not _write_users(users):
        return False
    sync()
    return True
