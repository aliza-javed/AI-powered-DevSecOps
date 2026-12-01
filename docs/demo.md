# Demo walkthrough (about 10 minutes)

Uses OWASP Juice Shop, a deliberately vulnerable app that runs locally in Docker.

## 1. Start everything

```bash
cp .env.example .env     # set ANTHROPIC_API_KEY and a random SENTINEL_ZAP_API_KEY
docker compose up --build
```

## 2. Show the safety rail first

```bash
curl -X POST localhost:8000/scan -H 'content-type: application/json' -d '{"target":"example-prod"}'
# 403 {"detail":"Target 'example-prod' is not marked authorized: true"}
```

## 3. Run a scan

Open http://localhost:8501, pick **juice-shop-docker**, keep all engines selected, and click **Start scan**. The progress bar walks through crawl, engines, AI triage, analysis, and fixes.

Or use the API:

```bash
JOB=$(curl -s -X POST localhost:8000/scan -H 'content-type: application/json' \
      -d '{"target":"juice-shop-docker","engines":["zap","nuclei"]}' | jq -r .id)
curl -s localhost:8000/status/$JOB | jq
```

## 4. Things to point out in the report

- **Severity changed by AI**: a finding whose badge says "scanner said medium". The analysis explains why the context made it more or less serious.
- **False positives**: tick "Show likely false positives". Each one has a stated reason and is never silently removed.
- **Suggested fix**: an expanded patch under a high-severity finding, labelled "review before applying".
- **Engine problems box**: if a tool was missing, the scan still finished with the others.

## 5. The CI story

Push a commit with an obvious bug, for example `cursor.execute(f"SELECT * FROM users WHERE id={user_id}")`. The **sast** job fails, and the uploaded `sentinel-report` artifact shows the finding, Claude's explanation, and a parameterised-query fix.
