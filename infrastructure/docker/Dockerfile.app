FROM python:3.12.16-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

RUN groupadd --system --gid 10001 accessproof \
    && useradd --system --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin accessproof \
    && install -d -o 10001 -g 10001 -m 0750 /var/lib/accessproof

COPY requirements.lock ./
RUN python -m pip install --no-cache-dir --require-hashes --only-binary=:all: -r requirements.lock

COPY app/__init__.py app/config.py app/dashboard.py app/dashboard_drift.py app/dashboard_findings.py app/dashboard_inventory.py app/dashboard_matrix.py app/drift.py app/findings.py app/main.py app/inventory.py app/inventory_cli.py app/persistence_cli.py app/policy.py app/reporting.py ./app/
COPY app/persistence/__init__.py app/persistence/engine.py app/persistence/models.py app/persistence/repository.py ./app/persistence/
COPY app/providers/__init__.py app/providers/keycloak.py ./app/providers/
COPY app/templates/ ./app/templates/
COPY app/static/ ./app/static/

COPY policies/baseline.yaml ./policies/

USER 10001:10001
EXPOSE 8000
CMD ["python", "-m", "uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-access-log"]
