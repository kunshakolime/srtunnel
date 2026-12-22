"""
helpers/ssh.py
Linux SSH user management: create, delete, update password, expiry, session handling.
"""

import datetime
import subprocess
import logging

logger = logging.getLogger(__name__)

LIMITS_CONF = "/etc/security/limits.conf"

# Shadow day 1 (1970-01-02). Used as a sentinel so disabled accounts are
# distinguishable from accounts that naturally expired. Day 0 is avoided
# because /etc/shadow treats it ambiguously (never expires vs. expired 1970-01-01).
DISABLED_EXPIRY = "1970-01-02"


def user_exists(username):
    return subprocess.run(['id', username], capture_output=True).returncode == 0


def create_user(username, password, max_logins=None):
    """Create a no-home, nologin system user for SSH tunneling."""
    try:
        subprocess.run(
            ['useradd', '--system', '--no-create-home', '--shell', '/usr/sbin/nologin', username],
            check=True
        )
        proc = subprocess.Popen(['chpasswd'], stdin=subprocess.PIPE, text=True)
        proc.communicate(f"{username}:{password}\n")
        if proc.returncode != 0:
            logger.error(f"chpasswd failed for '{username}'")
            return False
        if max_logins and max_logins > 0:
            set_maxlogins(username, max_logins)
        logger.info(f"Created user '{username}'")
        return True
    except Exception as e:
        logger.error(f"create_user '{username}': {e}")
        return False


def delete_user(username):
    """Kill all sessions and remove the Linux user."""
    try:
        if user_exists(username):
            for pat in [f'sshd: {username}', f'dropbear.*{username}']:
                subprocess.run(['pkill', '-KILL', '-f', pat], check=False)
            subprocess.run(['pkill', '-KILL', '-u', username], check=False)
            subprocess.run(['userdel', username], check=True)
            logger.info(f"Deleted user '{username}'")
        set_maxlogins(username, None)
        return True
    except Exception as e:
        logger.error(f"delete_user '{username}': {e}")
        return False


def update_password(username, password):
    try:
        proc = subprocess.Popen(['chpasswd'], stdin=subprocess.PIPE, text=True)
        proc.communicate(f"{username}:{password}\n")
        ok = proc.returncode == 0
        if ok:
            logger.info(f"Password updated for '{username}'")
        return ok
    except Exception as e:
        logger.error(f"update_password '{username}': {e}")
        return False


def get_expiry(username):
    """Read the account expiry date from shadow. Returns YYYY-MM-DD or None."""
    try:
        r = subprocess.run(['getent', 'shadow', username], capture_output=True, text=True, timeout=5)
        if r.returncode != 0:
            return None
        parts = r.stdout.strip().split(':')
        if len(parts) < 8:
            return None
        raw = parts[7].strip()
        if not raw:
            return None
        days = int(raw)
        if days <= 0:
            return None
        return (datetime.date(1970, 1, 1) + datetime.timedelta(days=days)).isoformat()
    except Exception as e:
        logger.error(f"get_expiry '{username}': {e}")
        return None


def get_shell(username):
    """Return the login shell for a local account, or None if it does not exist."""
    try:
        r = subprocess.run(['getent', 'passwd', username], capture_output=True, text=True, timeout=5)
        if r.returncode != 0:
            return None
        parts = r.stdout.strip().split(':')
        if len(parts) < 7:
            return None
        return parts[6] or None
    except Exception as e:
        logger.error(f"get_shell '{username}': {e}")
        return None


def account_status(expiry):
    """Return Active, Expired or Disabled from a shadow expiry date."""
    if not expiry:
        return "Active"
    if expiry[:10] == DISABLED_EXPIRY:
        return "Disabled"
    try:
        expired = datetime.date.today() >= datetime.date.fromisoformat(expiry[:10])
    except ValueError:
        expired = False
    return "Expired" if expired else "Active"


def get_account_info(username):
    """Return (status, expires) for a Linux account, or (None, None) if it does not exist."""
    if not user_exists(username):
        return None, None
    expiry = get_expiry(username)
    return account_status(expiry), expiry


def set_expiry(username, expires_at):
    """Set the account expiry date via chage. Pass None/'' to remove expiry."""
    try:
        if not expires_at:
            val = "-1"
        elif isinstance(expires_at, str):
            val = "1" if expires_at[:10] == DISABLED_EXPIRY else expires_at[:10]
        elif expires_at.isoformat() == DISABLED_EXPIRY:
            val = "1"
        else:
            val = expires_at.strftime("%Y-%m-%d")
        r = subprocess.run(['chage', '-E', val, username],
                           capture_output=True, text=True, timeout=10)
        if r.returncode != 0:
            logger.error(f"set_expiry '{username}' ({val}): {r.stderr.strip()}")
            return False
        logger.info(f"Expiry set for '{username}': {val}")
        return True
    except Exception as e:
        logger.error(f"set_expiry '{username}': {e}")
        return False


def get_maxlogins(username):
    """Read the user's maxlogins limit from limits.conf (None = unlimited)."""
    try:
        with open(LIMITS_CONF) as f:
            for line in f:
                stripped = line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                parts = stripped.split()
                if len(parts) >= 4 and parts[0] == username and parts[2] == "maxlogins":
                    try:
                        n = int(parts[3]) - 1
                        return n if n > 0 else None
                    except ValueError:
                        pass
    except FileNotFoundError:
        pass
    except Exception as e:
        logger.error(f"get_maxlogins '{username}': {e}")
    return None


def set_maxlogins(username, limit):
    """Write (or remove) a maxlogins entry in /etc/security/limits.conf."""
    try:
        try:
            lines = open(LIMITS_CONF).readlines()
        except FileNotFoundError:
            lines = []

        lines = [l for l in lines if not (l.strip().startswith(f"{username} ") and "maxlogins" in l)]

        if limit and limit > 0:
            lines.append(f"{username}    -    maxlogins    {limit + 1}\n")

        open(LIMITS_CONF, 'w').writelines(lines)
        return True
    except Exception as e:
        logger.error(f"set_maxlogins '{username}': {e}")
        return False
