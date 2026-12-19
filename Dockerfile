FROM python:3.12-slim

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

COPY pyproject.toml ./
RUN pip install --no-cache-dir .

COPY shared/ ./shared/
COPY services/ ./services/
COPY agent/ ./agent/
COPY simulator/ ./simulator/
COPY dashboard/ ./dashboard/
COPY config/ ./config/
COPY scripts/ ./scripts/

RUN mkdir -p /app/data
