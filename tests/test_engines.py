import json
from pathlib import Path

import pytest

from src.engines.nuclei_engine import parse_nuclei_output
from src.engines.semgrep_engine import parse_semgrep_output
from src.engines.zap_engine import parse_zap_alerts
from src.normalizer.schema import Finding, ScanReport, Severity, deduplicate
from src.reporting.report_builder import to_html, to_json
from src.utils.permission_guard import PermissionDenied, Target, check_permission, load_targets

NUCLEI_LINE = json.dumps({
    "template-id": "git-config", "host": "http://localhost:3000",
    "matched-at": "http://localhost:3000/.git/config",
    "info": {"name": "Git Config Disclosure", "severity": "medium", "description": "Exposed .git/config",
             "reference": ["https://example.org"], "classification": {"cwe-id": ["cwe-200"]}},
    "extracted-results": ["[core]"],
})

SEMGREP_JSON = json.dumps({"results": [{
    "check_id": "python.lang.security.audit.formatted-sql-query",
    "path": "app/db.py", "start": {"line": 42},
    "extra": {"message": "SQL built with string formatting", "severity": "ERROR", "lines": "cur.execute(f'...')",
              "metadata": {"cwe": ["CWE-89: SQL Injection"], "owasp": ["A03:2021 - Injection"], "confidence": "HIGH"}},
}]})

ZAP_ALERTS = [
    {"pluginId": "10038", "alert": "Content Security Policy Header Not Set", "risk": "Medium", "confidence": "3",
     "url": "http://localhost:3000/", "cweid": "693", "evidence": "", "description": "No CSP", "reference": "https://a\nhttps://b"},
    {"pluginId": "10096", "alert": "Timestamp Disclosure", "risk": "Informational", "confidence": "0",
     "url": "http://localhost:3000/main.js", "cweid": "200", "evidence": "1650000000"},
]


def test_nuclei_parse():
    [f] = parse_nuclei_output("noise line\n" + NUCLEI_LINE + "\n")
    assert f.engine == "nuclei" and f.severity == Severity.MEDIUM
    assert f.location.endswith("/.git/config") and f.cwe == ["CWE-200"]


def test_semgrep_parse():
    [f] = parse_semgrep_output(SEMGREP_JSON)
    assert f.severity == Severity.HIGH and f.line == 42
    assert f.cwe == ["CWE-89"] and f.confidence == "high"


def test_zap_parse_and_fp_flag():
    csp, ts = parse_zap_alerts(ZAP_ALERTS)
    assert csp.severity == Severity.MEDIUM and csp.cwe == ["CWE-693"] and len(csp.references) == 2
    assert ts.false_positive and ts.severity == Severity.INFO


def test_severity_aliases():
    assert Severity.parse("warning") == Severity.MEDIUM
    assert Severity.parse("Informational") == Severity.INFO
    assert Severity.parse("weird") == Severity.INFO
    assert Severity.HIGH.at_least("medium") and not Severity.LOW.at_least("high")


def test_dedupe_and_gate():
    f = Finding(engine="x", rule_id="r", title="t", location="a", severity=Severity.HIGH)
    report = ScanReport(target="t", findings=deduplicate([f, f.model_copy()]))
    assert len(report.findings) == 1
    assert report.exceeds("high") and not report.exceeds("critical")
    report.findings[0].false_positive = True
    assert not report.exceeds("info")


def test_report_escapes_untrusted_evidence():
    f = Finding(engine="zap", rule_id="1", title="XSS", location="http://x", evidence="<script>alert(1)</script>")
    html = to_html(ScanReport(target="t", findings=[f]))
    assert "<script>alert(1)</script>" not in html and "&lt;script&gt;" in html
    assert json.loads(to_json(ScanReport(target="t", findings=[f])))["findings"][0]["id"] == f.id


# --- permission guard ---

def _targets(**over):
    base = dict(name="t", url="https://app.example.com", authorized=True, scope=["example.com"])
    base.update(over)
    return {"t": Target(**base)}


def test_permission_ok():
    assert check_permission("t", _targets()).name == "t"


@pytest.mark.parametrize("over,msg", [
    ({"authorized": False}, "authorized"),
    ({"scope": []}, "scope"),
    ({"scope": ["other.com"]}, "not in its own scope"),
    ({"url": None, "source_path": None}, "neither"),
])
def test_permission_denied(over, msg):
    with pytest.raises(PermissionDenied, match=msg):
        check_permission("t", _targets(**over))


def test_unknown_target():
    with pytest.raises(PermissionDenied):
        check_permission("nope", {})


def test_scope_matching():
    t = _targets()["t"]
    assert t.in_scope("https://example.com/x") and t.in_scope("https://api.example.com")
    assert not t.in_scope("https://evil-example.com") and not t.in_scope("https://example.com.evil.io")


def test_bundled_targets_file_loads():
    targets = load_targets(Path(__file__).parent.parent / "config" / "targets.yaml")
    assert targets["example-prod"].authorized is False
