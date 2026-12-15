import re
from pathlib import Path

import pytest

from netwatch.web.app import create_app

STATIC = Path(__file__).resolve().parent.parent / "netwatch" / "web" / "static"


@pytest.fixture
def client(tmp_path):
    app = create_app(tmp_path)
    yield app.test_client()
    app.extensions["netwatch"]["repo"].close()


def read_static(name: str) -> str:
    return (STATIC / name).read_text(encoding="utf-8")


def test_index_served_with_fixed_warning_banner(client):
    r = client.get("/")
    html = r.data.decode()
    assert r.status_code == 200 and r.mimetype == "text/html"
    assert 'id="banner"' in html and "AVISO DE USO AUTORIZADO" in html and 'id="accept-warning"' in html
    banner = re.search(r'<div id="banner"[^>]*>', html, re.S).group(0)
    assert "sticky top-0" in banner
    assert "position: sticky" in read_static("style.css")  # still pinned if the Tailwind CDN cannot load


def test_panel_has_all_sections(client):
    html = client.get("/").data.decode()
    for element_id in ["networks", "gateway", "iface", "capture-start", "capture-stop", "pcap-file", "upload",
                       "pps-chart", "proto-chart", "alerts-body", "conversations-body", "ipmac-body",
                       "credentials-body", "packets-body", "f-ip", "f-protocol", "f-port", "session",
                       "alert-filter", "export-view"]:
        assert f'id="{element_id}"' in html, element_id
    for kind in ["alerts.csv", "alerts.json", "packets.csv", "session.pcap"]:
        assert f'data-export="{kind}"' in html
    assert html.count('role="tab"') == 5 and html.count('role="tabpanel"') == 5


def test_cdn_scripts_are_pinned_with_sri_and_allowed_by_csp(client):
    from netwatch.web.app import CDN_SCRIPTS
    r = client.get("/")
    html = r.data.decode()
    tags = re.findall(r"<script[^>]*>", html)
    external = [t for t in tags if 'src="https://' in t]
    assert [re.search(r'src="([^"]+)"', t).group(1) for t in external] == list(CDN_SCRIPTS)
    for tag in external:
        assert re.search(r'integrity="sha384-[A-Za-z0-9+/=]{64}"', tag) and 'crossorigin="anonymous"' in tag
    csp = r.headers["Content-Security-Policy"]
    script_src = re.search(r"script-src ([^;]+)", csp).group(1).split()
    assert script_src == ["'self'", *CDN_SCRIPTS]  # only those exact files, no inline scripts


def test_chartjs_local_fallback(client):
    assert "/static/chart.umd.min.js" in read_static("app.js")
    r = client.get("/static/chart.umd.min.js")
    assert r.status_code == 200 and b"Chart.js v4.4.1" in r.data[:200]  # same version as the CDN copy


def test_every_help_button_has_a_definition(client):
    html = client.get("/").data.decode()
    js = read_static("app.js")
    keys = set(re.findall(r'data-help="([a-z_]+)"', html))
    assert len(keys) >= 10
    for key in keys:
        assert re.search(rf"^\s+{key}: {{ title: ", js, re.M), key  # entry in GLOSSARY
    for label in re.findall(r"<label\b.*?</label>", html, re.S):
        assert "help-btn" not in label  # a button inside a <label> would end up in the field's accessible name


def test_no_inline_scripts(client):
    html = client.get("/").data.decode()
    assert re.findall(r"<script(?![^>]*src=)[^>]*>", html) == []
    assert not re.search(r"\son[a-z]+\s*=", html, re.IGNORECASE)  # no onclick=... handlers


def test_app_js_never_uses_innerhtml():
    js = read_static("app.js")
    for sink in ["innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function"]:
        assert sink not in js, sink
    assert "textContent" in js


def test_refresh_every_2_seconds():
    assert "REFRESH_MS = 2000" in read_static("app.js")


def test_security_headers(client):
    r = client.get("/")
    csp = r.headers["Content-Security-Policy"]
    assert "script-src 'self'" in csp and "default-src 'self'" in csp
    assert r.headers["X-Content-Type-Options"] == "nosniff"
    assert "Content-Security-Policy" in client.get("/api/status").headers
