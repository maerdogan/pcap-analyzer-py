"""Settings an admin can change online on Settings → Application settings.

They are kept in app_settings.json in the data folder, encrypted like the other records, and win over the environment variable of the
same name. Every reader asks for the value when it needs it, so a change takes effect without a restart. The data folder, the setup admin
and the secrets stay in the environment only: the encryption depends on them. While the data is locked, after a restart and before the
setup admin signs in, the environment applies.
"""
import os
import re
import threading
import time
from pathlib import Path

from . import vault

FILE = "app_settings.json"
EDITABLE = ("PCAP_ANALYZER_TTL_DAYS", "PCAP_ANALYZER_MAX_SIZE_MB", "PCAP_ANALYZER_ANALYSIS_TIMEOUT_S", "PCAP_ANALYZER_KEEP_CAPTURE",
            "PCAP_ANALYZER_TSHARK", "PCAP_ANALYZER_MERGECAP", "PCAP_ANALYZER_OPENCODE", "PCAP_ANALYZER_GEOIP_DIR", "PCAP_ANALYZER_HEALTH_PATHS",
            "PCAP_ANALYZER_CLIENT_IP_HEADER", "PCAP_ANALYZER_REQUEST_ID_HEADER", "PCAP_ANALYZER_AUDIT_STDOUT")
FIXED = ("PCAP_ANALYZER_WORKDIR", "PCAP_ANALYZER_ADMIN_USER", "PCAP_ANALYZER_MAX_JOBS")
SWITCHES = ("PCAP_ANALYZER_KEEP_CAPTURE", "PCAP_ANALYZER_AUDIT_STDOUT")
# the Settings attribute each setting fills, for the ones it has
ATTRIBUTES = {"PCAP_ANALYZER_TTL_DAYS": "ttl_days", "PCAP_ANALYZER_MAX_SIZE_MB": "max_size_mb", "PCAP_ANALYZER_ANALYSIS_TIMEOUT_S": "analysis_timeout_s",
              "PCAP_ANALYZER_KEEP_CAPTURE": "keep_capture", "PCAP_ANALYZER_TSHARK": "tshark", "PCAP_ANALYZER_MERGECAP": "mergecap",
              "PCAP_ANALYZER_GEOIP_DIR": "geoip_dir"}
RANGES = {"PCAP_ANALYZER_TTL_DAYS": (1, 3650), "PCAP_ANALYZER_MAX_SIZE_MB": (1, 1_000_000), "PCAP_ANALYZER_ANALYSIS_TIMEOUT_S": (10, 86400)}
HEADER = re.compile(r"[A-Za-z0-9-]+")

_lock = threading.Lock()
_workdir = None          # the data folder of the running app; set by the web app
_cache = {}              # workdir -> (checked at, file stamp, values)


class Bad(ValueError):
    """A value the page refuses. The message is a text to translate; name and the rest fill it."""

    def __init__(self, message, name, **more):
        super().__init__(message)
        self.name, self.more = name, more


def use(workdir):
    """Make the online settings of this data folder the ones get() reads."""
    global _workdir
    _workdir = Path(workdir)


def path(workdir):
    return Path(workdir) / FILE


def saved(workdir=None):
    """The values saved online, read again at most once a second and only when the file changed. Empty while the data is locked."""
    workdir = Path(workdir) if workdir is not None else _workdir
    if workdir is None:
        return {}
    now = time.monotonic()
    with _lock:
        hit = _cache.get(workdir)
        if hit and now - hit[0] < 1:
            return hit[2]
        try:
            st = path(workdir).stat()
            stamp = (st.st_mtime_ns, st.st_size)
        except OSError:
            stamp = None
        if hit and hit[1] == stamp and stamp is not None and hit[2]:
            _cache[workdir] = (now, stamp, hit[2])
            return hit[2]
        values = {}
        if stamp is not None:
            try:
                got = vault.read_json(path(workdir), {})
                values = {k: str(v) for k, v in got.items() if k in EDITABLE and str(v).strip()} if isinstance(got, dict) else {}
            except Exception:  # locked: the environment applies until it opens
                values = {}
        _cache[workdir] = (now, stamp, values)
        return values


def get(name, default=None, workdir=None):
    """The value in effect: saved online, then the environment variable, then the default."""
    v = saved(workdir).get(name) if name in EDITABLE else None
    if v is None:
        v = os.environ.get(name) or None
    return default if v is None else v


def source(name, workdir=None):
    """Where the value in effect comes from: "file", "env" or "default"."""
    if name in EDITABLE and name in saved(workdir):
        return "file"
    return "env" if os.environ.get(name) else "default"


def value(name, raw):
    """A saved text as the Settings attribute holds it."""
    if name in RANGES:
        return int(raw)
    if name in SWITCHES:
        return raw != "0"
    return raw


def check(name, v):
    if name not in EDITABLE:
        raise Bad("{name} cannot be changed here.", name)
    if name in RANGES:
        try:
            n = int(v)
        except ValueError:
            raise Bad("{name} must be a whole number.", name) from None
        lo, hi = RANGES[name]
        if not lo <= n <= hi:
            raise Bad("{name} must be between {min} and {max}.", name, min=lo, max=hi)
    elif name in SWITCHES:
        if v not in ("0", "1"):
            raise Bad("{name} must be 0 or 1.", name)
    elif name in ("PCAP_ANALYZER_TSHARK", "PCAP_ANALYZER_MERGECAP", "PCAP_ANALYZER_OPENCODE"):
        p = _absolute(name, v)
        if not p.is_file() or not os.access(p, os.X_OK):
            raise Bad("{name}: no program the app may run is there.", name)
    elif name == "PCAP_ANALYZER_GEOIP_DIR":
        if not _absolute(name, v).is_dir():
            raise Bad("{name}: the folder does not exist.", name)
    elif name == "PCAP_ANALYZER_HEALTH_PATHS":
        if any(p.strip() and not re.fullmatch(r"/\S*", p.strip()) for p in v.split(",")):
            raise Bad("{name}: each path must start with /.", name)
    elif name == "PCAP_ANALYZER_CLIENT_IP_HEADER":
        if not all(HEADER.fullmatch(p.strip()) for p in v.split(",")):
            raise Bad("{name}: header names, separated by commas.", name)
    elif name == "PCAP_ANALYZER_REQUEST_ID_HEADER":
        if not HEADER.fullmatch(v):
            raise Bad("{name}: one header name.", name)


def _absolute(name, v):
    p = Path(v)
    if not p.is_absolute():
        raise Bad("{name}: give the full path, starting with /.", name)
    return p


def save(workdir, values):
    """Check and save the given values; an empty value removes the setting, so the environment or the default applies again.
    Returns the names that changed."""
    workdir = Path(workdir)
    old = dict(saved(workdir))
    new, changed = dict(old), []
    for name in EDITABLE:
        if name not in values:
            continue
        v = (values[name] or "").strip()
        if v:
            check(name, v)
            new[name] = v
        else:
            new.pop(name, None)
        if v != old.get(name, ""):
            changed.append(name)
    if changed:
        workdir.mkdir(parents=True, exist_ok=True)
        vault.write_json(path(workdir), new, indent=2)
        with _lock:
            _cache.pop(workdir, None)
    return changed
