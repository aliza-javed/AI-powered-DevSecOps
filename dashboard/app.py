"""Streamlit dashboard:  streamlit run dashboard/app.py
Talks to the FastAPI service (SENTINEL_API_URL, default http://localhost:8000)."""
import os
import time

import httpx
import pandas as pd
import streamlit as st

API = os.getenv("SENTINEL_API_URL", "http://localhost:8000").rstrip("/")
SEV_ORDER = ["critical", "high", "medium", "low", "info"]

st.set_page_config(page_title="Sentinel AI", page_icon="🛡️", layout="wide")
st.title("🛡️ Sentinel AI")
st.caption("AI-assisted DevSecOps scanning. Only targets authorized in targets.yaml can be scanned.")


def api(method: str, path: str, **kw):
    try:
        r = httpx.request(method, f"{API}{path}", timeout=30, **kw)
    except httpx.HTTPError as exc:
        st.error(f"Cannot reach API at {API}: {exc}")
        st.stop()
    if r.status_code >= 400:
        st.error(f"{r.status_code}: {r.json().get('detail', r.text)}")
        return None
    return r.json()


with st.sidebar:
    st.header("New scan")
    targets = api("GET", "/targets") or []
    allowed = [t["name"] for t in targets if t["authorized"]]
    blocked = [t["name"] for t in targets if not t["authorized"]]
    target = st.selectbox("Target", allowed)
    if blocked:
        st.caption(f"Not authorized (hidden): {', '.join(blocked)}")
    health = api("GET", "/health") or {"engines": {}}
    engines = st.multiselect("Engines", list(health["engines"]),
                             default=[e for e, ok in health["engines"].items() if ok])
    st.caption(" · ".join(f"{'✅' if ok else '⚠️'} {e}" for e, ok in health["engines"].items()))
    use_ai = st.toggle("AI analysis (Claude)", value=True)
    if st.button("Start scan", type="primary", disabled=not (target and engines)):
        job = api("POST", "/scan", json={"target": target, "engines": engines, "use_ai": use_ai})
        if job:
            st.session_state["job_id"] = job["id"]

jobs = api("GET", "/status") or []
if not jobs:
    st.info("No scans yet. Pick a target in the sidebar.")
    st.stop()

job_id = st.session_state.get("job_id") or jobs[0]["id"]
labels = {j["id"]: f"{j['target']} · {j['status']} · {j['created_at'][:19]}" for j in jobs}
ids = list(labels)
job_id = st.selectbox("Scan", ids, index=ids.index(job_id) if job_id in ids else 0, format_func=labels.get)
job = api("GET", f"/status/{job_id}")

if job["status"] in ("queued", "running"):
    st.progress(job["progress"] / 100, text=job["message"])
    time.sleep(2)
    st.rerun()
if job["status"] == "failed":
    st.error(f"Scan failed: {job['error']}")
    st.stop()

report = api("GET", f"/report/{job_id}")
stats = report["stats"]
cols = st.columns(len(SEV_ORDER) + 1)
for col, sev in zip(cols, SEV_ORDER):
    col.metric(sev.capitalize(), stats[sev])
cols[-1].metric("False positives", stats["false_positives"])

for name, err in (report.get("engine_errors") or {}).items():
    st.warning(f"{name}: {err}")

c1, c2 = st.columns(2)
c1.link_button("Open HTML report", f"{API}/report/{job_id}?format=html")
if "pdf" in job["formats"]:
    c2.link_button("Download PDF", f"{API}/report/{job_id}?format=pdf")

findings = report["findings"]
show_fp = st.checkbox("Show likely false positives", value=False)
rows = []
for f in findings:
    if f["false_positive"] and not show_fp:
        continue
    sev = (f.get("ai") or {}).get("adjusted_severity") or f["severity"]
    rows.append({"severity": sev, "title": f["title"], "engine": f["engine"],
                 "location": f["location"] + (f":{f['line']}" if f.get("line") else ""),
                 "false positive": f["false_positive"], "id": f["id"]})
if rows:
    df = pd.DataFrame(rows)
    df["severity"] = pd.Categorical(df["severity"], SEV_ORDER, ordered=True)
    st.dataframe(df.sort_values("severity"), use_container_width=True, hide_index=True)

st.subheader("Details")
for f in findings:
    if f["false_positive"] and not show_fp:
        continue
    ai = f.get("ai") or {}
    with st.expander(f"[{(ai.get('adjusted_severity') or f['severity']).upper()}] {f['title']}"):
        st.write(f"**{f['engine']}** · `{f['rule_id']}` · {f['location']}")
        if f["false_positive"]:
            st.info(f["false_positive_reason"])
        if ai:
            st.write(ai["summary"])
            st.write(ai["risk_explanation"])
            st.caption(ai["severity_reason"])
        elif f["description"]:
            st.write(f["description"])
        if f.get("fix"):
            st.markdown("**Suggested fix** (review before applying)")
            st.write(f["fix"]["explanation"])
            st.code(f["fix"]["patch"], language=f["fix"]["language"])
