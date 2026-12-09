# AWS Attack Surface Management (ASM)

우리 조직이 소유한 AWS 자산의 외부 공격표면(열린 포트, 서비스/버전, 웹 노출, TLS, 취약점/오설정)을
점검하고 변화를 추적하는 웹 애플리케이션입니다.

> ⚠️ **소유하거나 명시적으로 승인받은 자산만 스캔하세요.** 스코프 allowlist 밖의 대상은 API와 워커 양쪽에서 거부됩니다.

- 아키텍처: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- 설계 결정: [docs/DECISIONS.md](docs/DECISIONS.md)
- 배포(EC2): [deploy/README.md](deploy/README.md)

## 빠른 시작

```bash
cp .env.example .env
# .env의 ADMIN_TOKEN, POSTGRES_PASSWORD, REDIS_PASSWORD를 바꾸세요. 토큰 생성 예:
python3 -c "import secrets; print(secrets.token_urlsafe(48))"
docker compose up -d --build
```

- 대시보드: http://127.0.0.1:8080 (ADMIN_TOKEN으로 로그인)
- 헬스체크: `curl http://127.0.0.1:8080/readyz`
- API 문서(dev 전용): http://127.0.0.1:8080/api/docs

## 로컬 개발

```bash
# backend
cd backend && python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt
pytest && ruff check .
uvicorn app.main:app --reload       # DATABASE_URL, REDIS_URL, ADMIN_TOKEN 환경 변수 필요

# frontend (Vite dev server가 /api를 localhost:8000으로 프록시)
cd frontend && npm ci && npm run dev
```

## 현재 상태

Phase 0(뼈대)이 완료된 상태입니다. 로드맵은 [ARCHITECTURE.md §7](docs/ARCHITECTURE.md#7-phase-로드맵)에 있습니다.
