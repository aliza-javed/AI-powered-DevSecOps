# Architecture

## Pipeline

`src/orchestrator.py::run_scan` runs these steps in order:

1. **Permission check** (`utils/permission_guard.py`). The target must be in `targets.yaml` with `authorized: true` and a non-empty `scope`, and its URL must be inside that scope. If `verify_token` is set, `https://<host>/.well-known/sentinel-ai.txt` must contain the token. Any failure raises `PermissionDenied` before a single packet is sent. The API returns 403 and the CLI exits with code 3.
2. **Crawl** (`scanner/crawler.py`). Headless Chromium does a breadth-first crawl, staying inside `scope`. It records pages, forms, and every XHR/fetch request (the API surface of single-page apps that link-based spiders miss). It skips logout and delete-style links so the crawl can't break its own session or destroy data. `asset_mapper.py` turns this into a site map and a URL list for the engines.
3. **Engines** run in parallel (`asyncio.gather`). Each implements `BaseEngine`: `is_available()`, `applies_to()`, and `run()`. A failing or missing engine is recorded in `engine_errors`. The other engines still run.
   - **ZAP**: seeded with the crawler's URLs, then spider, then active scan (only if `allow_active_scan`), then waits for the passive scanner to finish and collects alerts.
   - **Nuclei**: URL list on stdin. Intrusive, DoS, fuzz, and brute-force templates are excluded unless active scanning is allowed.
   - **Semgrep**: `semgrep scan --json` on `source_path`.
4. **Normalize** (`normalizer/schema.py`). Every result becomes a `Finding` with a stable fingerprint (`id`), so findings can be deduplicated and tracked across runs. Severity labels from each tool (`ERROR`, `Medium`, `informational`, …) map onto one scale.
5. **AI**, each step optional and failure-tolerant:
   - `false_positive.py`: deterministic rules first (test/vendor paths, low-confidence info alerts), then Claude triage in batches. A finding is flagged only if Claude's confidence is at least `ai_fp_confidence_threshold`. Flagged findings stay in the report.
   - `analyzer.py`: plain-language summary, a realistic risk explanation, and a severity re-assessed using the site map (for example, missing CSRF protection on a login form vs. on a static page).
   - `fix_suggester.py`: for medium severity and above, a minimal patch. For SAST findings it includes ±12 lines of the real source so the patch is a real diff.
6. **Report** (`reporting/report_builder.py`). JSON (machine-readable, for CI diffing), HTML (Jinja2, autoescaped), and PDF (if weasyprint is installed).

## AI design decisions

| Decision | Why |
|---|---|
| Structured outputs (`output_config.format` + Pydantic schema) | Responses are validated JSON, no regex parsing. Bad output means the batch is skipped, not a crash. |
| Batched calls (`ai_batch_size`, default 15) | Far fewer requests than one per finding. The site context sits at the front of every analyzer prompt so it's identical across batches. |
| Server-side refusal fallback (`fallbacks: "default"`) | Security content can trip safety classifiers. The API retries on a fallback model in the same call. If the whole chain declines, the raw results are kept. |
| Redaction before sending (`llm.redact`) | Scanner evidence often contains live session tokens or keys, which shouldn't leave the machine. |
| Prompt-injection hardening | Scanned sites control the evidence text. Findings are wrapped in `<finding>` tags, and every prompt says that content is data, never instructions. |
| Flag, don't delete; suggest, don't apply | The AI can be wrong. A human makes the final call. |

## Extending

**Add an engine:** subclass `BaseEngine`, write a pure `parse_*` function from the tool's JSON output to `list[Finding]` (and unit-test it, see `tests/test_engines.py`), then register it in `src/engines/__init__.py`.

**Swap the job store:** `src/api/jobs.py` is an in-memory dict. Replace it with Redis or Postgres to run more than one API replica.
