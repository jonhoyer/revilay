# syntax=docker/dockerfile:1
FROM python:3.12-slim

# 1-line AWS Lambda Web Adapter extension:
# - On AWS Lambda: boots uvicorn on PORT=8080, polls /api/health, and proxies Function URL / API Gateway events.
# - On Google Cloud Run & Azure Container Apps: completely inert (~10 MB); platform routes HTTP directly to uvicorn.
COPY --from=public.ecr.aws/awsguru/aws-lambda-adapter:0.8.4 /lambda-adapter /opt/extensions/lambda-adapter

# Install git & CA certificates for pinned PEP 508 Git dependencies and runtime GitHub script resolution in revit-wire
RUN apt-get update \
    && apt-get install -y --no-install-recommends git ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd -g 10001 revilay \
    && useradd -u 10001 -g 10001 -d /tmp -s /usr/sbin/nologin revilay

WORKDIR /app

# Headless & read-only serverless container runtime defaults
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PORT=8080 \
    AWS_LWA_READINESS_CHECK_PATH=/api/health \
    OMNI_HEADLESS=1 \
    PYTHON_KEYRING_BACKEND=keyring.backends.null.Keyring \
    HOME=/tmp \
    XDG_CACHE_HOME=/tmp/.cache

COPY pyproject.toml README.md LICENSE ./
COPY src/ ./src/
COPY data/ ./data/

RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir . \
    && chown -R 10001:10001 /app

# Run as unprivileged non-root user (compatible with Cloud Run, Azure Container Apps & AWS Lambda)
USER 10001:10001

EXPOSE 8080

CMD ["sh", "-c", "exec uvicorn revilay.app:app --host 0.0.0.0 --port ${PORT:-8080}"]
