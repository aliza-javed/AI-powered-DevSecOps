FROM python:3.12-slim

ARG NUCLEI_VERSION=3.3.7
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 \
    # Shared browser location, readable by the non-root user (not root's ~/.cache).
    PLAYWRIGHT_BROWSERS_PATH=/opt/ms-playwright

RUN apt-get update && apt-get install -y --no-install-recommends curl unzip ca-certificates libatomic1 \
    && curl -sSL -o /tmp/nuclei.zip \
       "https://github.com/projectdiscovery/nuclei/releases/download/v${NUCLEI_VERSION}/nuclei_${NUCLEI_VERSION}_linux_amd64.zip" \
    && unzip /tmp/nuclei.zip nuclei -d /usr/local/bin && rm /tmp/nuclei.zip \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -m sentinel

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt semgrep \
    && playwright install --with-deps chromium \
    && chmod -R a+rX /opt/ms-playwright

COPY --chown=sentinel . .
USER sentinel
# Templates go to the runtime user's home; without them nuclei scans nothing, so fail the build.
RUN nuclei -update-templates -silent

EXPOSE 8000
CMD ["uvicorn", "src.api.main:app", "--host", "0.0.0.0", "--port", "8000"]
