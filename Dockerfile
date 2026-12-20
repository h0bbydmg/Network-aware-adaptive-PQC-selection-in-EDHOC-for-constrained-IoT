FROM python:3.11-slim-trixie

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
        gcc libssl-dev iproute2 \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY edhoc/ edhoc/
COPY phase1_sweep/sweep.py phase1_sweep/sweep.py
COPY phase2_sweep/sweep.py phase2_sweep/sweep.py
COPY selftest.py .
COPY tools/ tools/

ENV PYTHONPATH=/app PYTHONUNBUFFERED=1
