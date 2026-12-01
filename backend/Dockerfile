FROM python:3.12.14-slim@sha256:f77ac9e44ae96ef2c90b8053ea08c31f8be030f824196b0ae4db6d462c84e51f AS base
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends git curl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --uid 10001 bugforge
ENV PYTHONDONTWRITEBYTECODE=1
EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]

FROM base AS development
COPY requirements-dev.lock .
RUN pip install --no-cache-dir --only-binary=:all: --require-hashes -r requirements-dev.lock
COPY . .
USER bugforge

FROM base AS runtime
COPY requirements-runtime.lock .
RUN pip install --no-cache-dir --only-binary=:all: --require-hashes -r requirements-runtime.lock
COPY alembic.ini .
COPY alembic ./alembic
COPY app ./app
USER bugforge
