# syntax=docker/dockerfile:1
FROM python:3.12-slim AS base
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
WORKDIR /app
COPY requirements.txt .
RUN pip install -r requirements.txt
RUN useradd --create-home --uid 10001 asm
COPY --chown=asm:asm . .

# ── API / beat ──────────────────────────────────────────
FROM base AS api
USER asm
EXPOSE 8000
CMD ["./entrypoint-api.sh"]

# ── Worker: 스캐너 바이너리 포함 ───────────────────────
FROM base AS worker
# nmap 은 배포판 패키지. ProjectDiscovery 도구(naabu/httpx/tlsx/nuclei)는
# Phase 1 에서 공식 릴리스 바이너리를 버전 고정 + SHA256 검증으로 설치한다.
RUN apt-get update \
 && apt-get install -y --no-install-recommends nmap libpcap0.8 ca-certificates \
 && rm -rf /var/lib/apt/lists/*
USER asm
CMD ["celery", "-A", "app.worker.celery_app", "worker", "--loglevel=INFO"]
