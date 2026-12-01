# 🛡️ Sentinel AI

**AI-assisted DevSecOps scanner.** Sentinel AI runs industry-standard security tools against your app, merges their output into one format, and uses Claude to filter false positives, explain each risk in plain language, and suggest a fix. It runs from a REST API, a dashboard, or your CI pipeline.

| Layer | Tooling | What it finds |
|---|---|---|
| Discovery | Playwright crawler | Pages, forms, and the XHR/fetch API calls that only appear after JavaScript runs |
| DAST | OWASP ZAP | Runtime issues: XSS, injection, missing headers, insecure cookies |
| Known vulns | Nuclei | CVEs, exposed files (`.git`, `.env`), misconfigured panels |
| SAST | Semgrep | Insecure code patterns in the source |
| AI | Claude (`claude-opus-5-5`) | False-positive triage, severity re-assessment with site context, fix suggestions |

> ⚠️ **Only scan systems you own or have written permission to test.** Sentinel AI refuses any target that isn't marked `authorized: true` in `config/targets.yaml`. It can also require a proof-of-control token on the site. The bundled demo target is OWASP Juice Shop, an app built to be attacked.

## How it works

```
targets.yaml ─▶ permission_guard ─▶ crawler ─▶ ┌ ZAP     ┐
                                               ├ Nuclei  ├─▶ normalizer ─▶ AI triage ─▶ AI analysis ─▶ AI fixes ─▶ JSON / HTML / PDF
                       source code ──────────▶ └ Semgrep ┘    (one schema)   (flag FPs)    (severity)     (suggest only)
```

- **One schema.** Every engine's output becomes a `Finding` ([src/normalizer/schema.py](src/normalizer/schema.py)), so the report, the AI, and the CI gate don't care which tool found it.
- **AI is advisory.** False positives are *flagged*, never deleted. Fixes are *suggested*, never applied. If Claude is unavailable or declines a request, the raw scanner results are still reported.
- **Data hygiene.** Evidence is stripped of tokens, passwords, AWS keys, and JWTs before it's sent to the API. Scanner output is treated as untrusted: it's wrapped in tags the model is told never to follow, and HTML-escaped in reports.

## Quick start (Docker)

```bash
cp .env.example .env          # add ANTHROPIC_API_KEY (optional) and a random SENTINEL_ZAP_API_KEY
docker compose up --build
```

- Dashboard: http://localhost:8501. Pick **juice-shop-docker** and start a scan.
- API docs: http://localhost:8000/docs

## Local development

```bash
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt
playwright install chromium
pytest

uvicorn src.api.main:app --reload          # API on :8000
streamlit run dashboard/app.py             # dashboard on :8501
python -m src.cli scan self --engines semgrep   # CLI (semgrep needs Linux/macOS/WSL)
```

Engines that aren't installed are skipped and reported. The scan doesn't crash.

## API

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/targets` | List configured targets and whether each one is authorized |
| `POST` | `/scan` | `{"target": "juice-shop", "engines": ["zap","nuclei"], "use_ai": true}` returns a job (403 if not authorized) |
| `GET` | `/status/{id}` | Progress and stats |
| `GET` | `/report/{id}?format=json\|html\|pdf` | The report |
| `GET` | `/health` | Which engines are available |

## CI/CD

[.github/workflows/security-scan.yml](.github/workflows/security-scan.yml) runs on every push and PR:

1. **test**: ruff and pytest.
2. **sast**: Semgrep on this repo, AI triage if the `ANTHROPIC_API_KEY` secret is set. **Fails the build on any high or critical finding** (`--fail-on`). The HTML/JSON report is uploaded as an artifact.
3. **dast** (manual trigger): crawls and scans a throwaway Juice Shop container.

CLI exit codes: `0` passed, `1` findings at or above the threshold, `2` no engine ran, `3` target not authorized.

## Configuration

All settings are in [config/settings.py](config/settings.py) and can be overridden with `SENTINEL_*` env vars. Useful ones:

| Variable | Default | |
|---|---|---|
| `SENTINEL_AI_ENABLED` | `true` | Turn the Claude layer off entirely |
| `SENTINEL_AI_MODEL` | `claude-opus-5-5` | |
| `SENTINEL_AI_EFFORT` | `medium` | `low`/`medium`/`high`/`xhigh`/`max`. Trades depth for cost |
| `SENTINEL_AI_FP_CONFIDENCE_THRESHOLD` | `0.8` | Claude must be this sure before a finding is flagged |
| `SENTINEL_FAIL_ON` | `high` | CI gate threshold |

## Project layout

See [docs/architecture.md](docs/architecture.md) for the design and [docs/demo.md](docs/demo.md) for a walkthrough.

## License

MIT
