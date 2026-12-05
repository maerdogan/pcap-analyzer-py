"""Settings an admin changes online: checked, saved through the vault, read at once and over the environment."""
import pytest

from pcap_analyzer import app_settings, parser
from pcap_analyzer.config import Settings


def test_saved_value_wins_over_the_start_value_and_an_empty_one_brings_it_back(tmp_path):
    s = Settings(workdir=tmp_path / "work", ttl_days=7, keep_capture=True)
    assert app_settings.save(s.workdir, {"PCAP_ANALYZER_TTL_DAYS": "30", "PCAP_ANALYZER_KEEP_CAPTURE": "0"}) == ["PCAP_ANALYZER_TTL_DAYS", "PCAP_ANALYZER_KEEP_CAPTURE"]
    assert (s.ttl_days, s.keep_capture) == (30, False)
    assert app_settings.source("PCAP_ANALYZER_TTL_DAYS", s.workdir) == "file"
    app_settings.save(s.workdir, {"PCAP_ANALYZER_TTL_DAYS": "", "PCAP_ANALYZER_KEEP_CAPTURE": ""})
    assert (s.ttl_days, s.keep_capture) == (7, True)


@pytest.mark.parametrize("name, value", [("PCAP_ANALYZER_TTL_DAYS", "0"), ("PCAP_ANALYZER_TTL_DAYS", "x"), ("PCAP_ANALYZER_KEEP_CAPTURE", "2"),
                                         ("PCAP_ANALYZER_TSHARK", "tshark"), ("PCAP_ANALYZER_TSHARK", "/nonexistent/tshark"),
                                         ("PCAP_ANALYZER_GEOIP_DIR", "/nonexistent"), ("PCAP_ANALYZER_HEALTH_PATHS", "/ok,bad"),
                                         ("PCAP_ANALYZER_REQUEST_ID_HEADER", "x id")])
def test_a_bad_value_is_refused_and_nothing_is_saved(tmp_path, name, value):
    with pytest.raises(app_settings.Bad):
        app_settings.save(tmp_path, {name: value})
    assert not app_settings.path(tmp_path).exists()


def test_a_setting_kept_in_the_environment_is_not_saved(tmp_path):
    assert app_settings.save(tmp_path, {"PCAP_ANALYZER_WORKDIR": "/elsewhere", "PCAP_ANALYZER_ADMIN_USER": "root"}) == []
    assert not app_settings.path(tmp_path).exists()


def test_the_parser_reads_the_headers_saved_online(tmp_path, monkeypatch):
    monkeypatch.setattr(app_settings, "_workdir", tmp_path)
    app_settings.save(tmp_path, {"PCAP_ANALYZER_CLIENT_IP_HEADER": "X-Origin, X-Real-IP", "PCAP_ANALYZER_HEALTH_PATHS": "/alive"})
    assert parser.client_ip_headers() == ["x-origin", "x-real-ip"]
    assert parser.health_check("/alive", None)
