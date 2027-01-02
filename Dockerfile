FROM node:22-alpine AS frontend-builder

WORKDIR /app/frontend
COPY frontend/ ./
RUN if [ -f package-lock.json ]; then npm ci; else npm install; fi \
    && npm run build

FROM python:3.12.16-alpine3.25 AS builder


ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy

WORKDIR /app

RUN apk update \
    && apk upgrade --no-cache \
    && apk add --no-cache ca-certificates

COPY pyproject.toml uv.lock .python-version ./
RUN pip install --no-cache-dir "uv==0.14.0" \
    && uv sync --locked --no-dev --no-install-project --no-cache

FROM python:3.12.16-alpine3.25 AS runtime

ARG APP_VERSION=0.3.0
ARG APP_REVISION=
ARG BUILD_TIMESTAMP=
ARG RELEASE_ID=

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/app/.venv/bin:$PATH" \
    OGNIVAR_APP_VERSION=${APP_VERSION} \
    OGNIVAR_APP_REVISION=${APP_REVISION} \
    OGNIVAR_BUILD_TIMESTAMP=${BUILD_TIMESTAMP} \
    OGNIVAR_RELEASE_ID=${RELEASE_ID} \
    OGNIVAR_FRONTEND_DIST_DIR=/app/frontend/dist

LABEL org.opencontainers.image.title="ognivar-monitor" \
      org.opencontainers.image.version="${APP_VERSION}" \
      org.opencontainers.image.revision="${APP_REVISION}" \
      org.opencontainers.image.created="${BUILD_TIMESTAMP}" \
      com.ognivar.release.id="${RELEASE_ID}"

WORKDIR /app

RUN apk update \
    && apk upgrade --no-cache \
    && apk add --no-cache ca-certificates postgresql17-client

COPY --from=builder /app/.venv /app/.venv
COPY app ./app
COPY alembic ./alembic
COPY alembic.ini ./
COPY --from=frontend-builder /app/frontend/dist ./frontend/dist

RUN /usr/local/bin/python -m pip uninstall -y pip setuptools wheel \
    && addgroup -S -g 10001 appuser \
    && adduser -S -D -H -u 10001 -G appuser -s /sbin/nologin appuser \
    && mkdir -p /var/lib/ognivar/backups \
    && chown -R appuser:appuser /app /var/lib/ognivar

USER appuser
EXPOSE 8000
STOPSIGNAL SIGTERM
HEALTHCHECK --interval=30s --timeout=10s --start-period=15s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/ready', timeout=8)"]
CMD ["uvicorn", "app.api:app", "--host", "0.0.0.0", "--port", "8000"]
