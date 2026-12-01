"""Write a ScanReport as JSON, HTML and (optionally) PDF."""
from __future__ import annotations

from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

from config.settings import get_settings
from src.normalizer.schema import ScanReport, Severity
from src.utils.logger import get_logger

log = get_logger("report")
_env = Environment(
    loader=FileSystemLoader(Path(__file__).parent / "templates"),
    autoescape=select_autoescape(["html"]),   # scanner evidence is untrusted: always escape
)


def to_json(report: ScanReport) -> str:
    return report.model_dump_json(indent=2)


def to_html(report: ScanReport) -> str:
    return _env.get_template("report.html").render(r=report, severities=list(Severity))


def to_pdf(report: ScanReport) -> bytes | None:
    try:
        from weasyprint import HTML  # optional dependency
    except Exception:  # ImportError or missing system libs (cairo/pango)
        log.warning("weasyprint not available; skipping PDF output")
        return None
    return HTML(string=to_html(report)).write_pdf()


def write_all(report: ScanReport, out_dir: Path | None = None, pdf: bool = True) -> dict[str, Path]:
    out_dir = Path(out_dir or get_settings().reports_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = report.started_at.strftime("%Y%m%d-%H%M%S")
    base = out_dir / f"{report.target}-{stamp}"
    paths = {"json": base.with_suffix(".json"), "html": base.with_suffix(".html")}
    paths["json"].write_text(to_json(report), encoding="utf-8")
    paths["html"].write_text(to_html(report), encoding="utf-8")
    if pdf and (data := to_pdf(report)):
        paths["pdf"] = base.with_suffix(".pdf")
        paths["pdf"].write_bytes(data)
    log.info("Report written: %s", ", ".join(str(p) for p in paths.values()))
    return paths
