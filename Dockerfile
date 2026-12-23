FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
WORKDIR /app

RUN apt-get update \\
    && apt-get install -y --no-install-recommends ca-certificates \\
    && rm -rf /var/lib/apt/lists/*

COPY pyproject.toml .python-version ./
RUN pip install --no-cache-dir --upgrade pip && pip install --no-cache-dir \
    "alembic>=1.18,<2" "argon2-cffi>=23,<26" "email-validator>=2.2,<3" \
    "fastapi>=0.128,<1" "httpx>=0.28,<1" \
    "psycopg[binary]>=3.2,<4" \
    "sqlalchemy>=2.0,<3" "uvicorn[standard]>=0.40,<1"
COPY app ./app
COPY alembic ./alembic
COPY alembic.ini ./
RUN useradd --create-home --uid 10001 appuser && chown -R appuser:appuser /app
USER appuser
EXPOSE 8000
CMD ["uvicorn", "app.api:app", "--host", "0.0.0.0", "--port", "8000"]
