"""Settings, all taken from environment variables so every install type works the same. An admin can change some of them online
(app_settings); those win over what the environment gave when the app started."""
import os
from dataclasses import dataclass, field
from pathlib import Path


def _default_workdir():
    return Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local/share")) / "pcap-analyzer"


@dataclass
class Settings:
    workdir: Path = field(default_factory=lambda: Path(os.environ.get("PCAP_ANALYZER_WORKDIR", _default_workdir())))
    max_size_mb: int = field(default_factory=lambda: int(os.environ.get("PCAP_ANALYZER_MAX_SIZE_MB", "1000")))
    ttl_days: int = field(default_factory=lambda: int(os.environ.get("PCAP_ANALYZER_TTL_DAYS", "7")))
    tshark: str = field(default_factory=lambda: os.environ.get("PCAP_ANALYZER_TSHARK", "tshark"))
    geoip_dir: str | None = field(default_factory=lambda: os.environ.get("PCAP_ANALYZER_GEOIP_DIR") or None)  # MaxMind GeoLite2 .mmdb files
    keep_capture: bool = field(default_factory=lambda: os.environ.get("PCAP_ANALYZER_KEEP_CAPTURE", "1") != "0")
    mergecap: str = field(default_factory=lambda: os.environ.get("PCAP_ANALYZER_MERGECAP", "mergecap"))
    max_jobs: int = field(default_factory=lambda: int(os.environ.get("PCAP_ANALYZER_MAX_JOBS", "2")))
    analysis_timeout_s: int = field(default_factory=lambda: int(os.environ.get("PCAP_ANALYZER_ANALYSIS_TIMEOUT_S", "600")))
    admin_user: str = field(default_factory=lambda: os.environ.get("PCAP_ANALYZER_ADMIN_USER", "admin"))
    admin_password: str | None = field(default_factory=lambda: os.environ.get("PCAP_ANALYZER_ADMIN_PASSWORD"))
    admin_password_hash: str | None = field(default_factory=lambda: os.environ.get("PCAP_ANALYZER_ADMIN_PASSWORD_HASH"))
    trusted_proxies: str | None = field(default_factory=lambda: os.environ.get("PCAP_ANALYZER_TRUSTED_PROXIES") or None)
    behind_proxy: bool = field(default_factory=lambda: os.environ.get("PCAP_ANALYZER_BEHIND_PROXY", "") == "1")
    hsts_s: int = field(default_factory=lambda: int(os.environ.get("PCAP_ANALYZER_HSTS_S", "31536000")))

    def __getattribute__(self, name):
        value = object.__getattribute__(self, name)
        env = _ONLINE.get(name)
        if env is None:
            return value
        from . import app_settings  # app_settings reads through the vault, which needs this module first
        raw = app_settings.saved(object.__getattribute__(self, "workdir")).get(env)
        return value if raw is None else app_settings.value(env, raw)


# Settings attributes an admin can change online, and the setting each comes from
_ONLINE = {"ttl_days": "PCAP_ANALYZER_TTL_DAYS", "max_size_mb": "PCAP_ANALYZER_MAX_SIZE_MB", "analysis_timeout_s": "PCAP_ANALYZER_ANALYSIS_TIMEOUT_S",
           "keep_capture": "PCAP_ANALYZER_KEEP_CAPTURE", "tshark": "PCAP_ANALYZER_TSHARK", "mergecap": "PCAP_ANALYZER_MERGECAP", "geoip_dir": "PCAP_ANALYZER_GEOIP_DIR"}
