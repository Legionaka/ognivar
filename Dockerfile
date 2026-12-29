FROM python:3.12-slim

ARG APP_VERSION=0.3.0
ARG APP_REVISION=
ARG BUILD_TIMESTAMP=
ARG RELEASE_ID=

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    OGNIVAR_APP_VERSION=${APP_VERSION} \
    OGNIVAR_APP_REVISION=${APP_REVISION} \
    OGNIVAR_BUILD_TIMESTAMP=${BUILD_TIMESTAMP} \
    OGNIVAR_RELEASE_ID=${RELEASE_ID}

LABEL org.opencontainers.image.title="OGNIVAR Monitor API" \
      org.opencontainers.image.version="${APP_VERSION}" \
      org.opencontainers.image.revision="${APP_REVISION}" \
      org.opencontainers.image.created="${BUILD_TIMESTAMP}" \
      com.ognivar.release.id="${RELEASE_ID}"

WORKDIR /app

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates postgresql-client \
    && rm -rf /var/lib/apt/lists/*

COPY pyproject.toml uv.lock .python-version ./
RUN pip install --no-cache-dir "uv==0.10.0" \
    && uv sync --locked --no-dev --no-install-project --no-cache
ENV PATH="/app/.venv/bin:$PATH"

COPY app ./app
COPY alembic ./alembic
COPY alembic.ini ./
RUN useradd --create-home --uid 10001 --shell /usr/sbin/nologin appuser \
    && mkdir -p /var/lib/ognivar/backups \
    && chown -R appuser:appuser /app /var/lib/ognivar
USER appuser
EXPOSE 8000
STOPSIGNAL SIGTERM
HEALTHCHECK --interval=30s --timeout=10s --start-period=15s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/ready', timeout=8)"]
CMD ["uvicorn", "app.api:app", "--host", "0.0.0.0", "--port", "8000"]
