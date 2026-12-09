# ── 공통: API / beat ─────────────────────────────────────────
FROM python:3.12-slim AS base
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
WORKDIR /app
COPY requirements.txt .
RUN pip install -r requirements.txt
RUN useradd --create-home --uid 10001 asm
COPY --chown=asm:asm . .

FROM base AS api
USER asm
EXPOSE 8000
CMD ["./entrypoint-api.sh"]

# ── 스캐너 빌드: ProjectDiscovery 공식 소스를 고정 버전으로 빌드 ──────────
# 모듈 내용은 Go checksum DB(sum.golang.org)로 검증된다(변조 시 빌드 실패). docs/DECISIONS.md D-013 참고.
FROM ubuntu:24.04 AS pdtools
ARG GO_TOOLCHAIN=go1.27.5
ARG NAABU_VERSION=v2.8.0
ARG HTTPX_VERSION=v1.13.1
ARG TLSX_VERSION=v1.5.2
ARG NUCLEI_VERSION=v3.11.1
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends golang-go gcc libc6-dev libpcap-dev ca-certificates \
 && rm -rf /var/lib/apt/lists/*
ENV GOTOOLCHAIN=${GO_TOOLCHAIN} GOPROXY=https://proxy.golang.org GOSUMDB=sum.golang.org \
    GOFLAGS=-trimpath CGO_ENABLED=1 GOBIN=/out
RUN go install github.com/projectdiscovery/naabu/v2/cmd/naabu@${NAABU_VERSION} \
 && go install github.com/projectdiscovery/httpx/cmd/httpx@${HTTPX_VERSION} \
 && go install github.com/projectdiscovery/tlsx/cmd/tlsx@${TLSX_VERSION} \
 && go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@${NUCLEI_VERSION} \
 && go version -m /out/naabu | head -3

# ── Worker: Ubuntu 24.04 (스캐너 EC2와 같은 배포판, nmap 7.94) ──────────────
FROM ubuntu:24.04 AS worker
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 \
    PATH=/opt/venv/bin:$PATH HOME=/home/asm \
    NUCLEI_TEMPLATES_DIR=/home/asm/nuclei-templates NMAP_SERVICES_PATH=/usr/share/nmap/nmap-services
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      python3.12 python3.12-venv nmap libpcap0.8t64 ca-certificates \
      libpango-1.0-0 libpangoft2-1.0-0 libharfbuzz-subset0 fontconfig fonts-nanum \
 && rm -rf /var/lib/apt/lists/* \
 && python3.12 -m venv /opt/venv \
 && useradd --create-home --uid 10001 asm
WORKDIR /app
COPY requirements.txt requirements-worker.txt ./
RUN pip install -r requirements-worker.txt
COPY --from=pdtools /out/ /usr/local/bin/
COPY --chown=asm:asm . .
RUN mkdir -p /home/asm/nuclei-templates && chown -R asm:asm /home/asm
USER asm
# 도구들은 첫 실행 때 $HOME/.config 를 만든다. root로 실행하면 그 디렉터리가 root 소유가 되어
# 런타임에 "permission denied: could not read flags"로 실패하므로 반드시 asm 사용자로 확인한다.
RUN naabu -version 2>&1 | tail -1 && httpx -version 2>&1 | tail -1 && tlsx -version 2>&1 | tail -1 \
 && nuclei -version 2>&1 | tail -1 && nmap --version | head -1 \
 && python -c "import weasyprint; print('weasyprint', weasyprint.__version__)" && fc-list | grep -qi nanumgothic \
 && test -O "$HOME/.config"
ENTRYPOINT ["./entrypoint-worker.sh"]
CMD ["celery", "-A", "app.worker.celery_app", "worker", "--loglevel=INFO", "--concurrency=2", "-Q", "scans,default"]
