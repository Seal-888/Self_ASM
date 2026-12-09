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

## API로 스캔하기 (Phase 1)

```bash
export ASM=http://127.0.0.1:8080 TOKEN=<ADMIN_TOKEN>
H="Authorization: Bearer $TOKEN"

# 1) 스캔해도 되는 범위를 스코프에 등록 (소유하거나 승인받은 대역만)
curl -s -H "$H" -H 'Content-Type: application/json' -d '{"cidr":"203.0.113.0/24","type":"allow"}' $ASM/api/v1/scope

# 2) 대상 등록 (스코프 밖이면 422 + 사유)
curl -s -H "$H" -H 'Content-Type: application/json' -d '{"value":"203.0.113.0/28","label":"prod-web"}' $ASM/api/v1/targets

# 3) 스캔 요청 → 진행률 조회
curl -s -H "$H" -H 'Content-Type: application/json' -d '{"target_id":1,"profile":"quick"}' $ASM/api/v1/scans
curl -s -H "$H" $ASM/api/v1/scans/1

# 4) 결과
curl -s -H "$H" "$ASM/api/v1/hosts?sort=risk"
curl -s -H "$H" "$ASM/api/v1/findings?severity=critical&severity=high&status=open"
```

API 전체 목록은 [ARCHITECTURE.md §4.6](docs/ARCHITECTURE.md)과 dev 모드의 `/api/docs`에 있습니다.

### 랩으로 직접 확인하기
의도적으로 취약한 대상 3개를 띄워 실제 스캐너로 전체 흐름을 볼 수 있습니다. 사설 대역 스캔이 허용되므로 운영 환경에서는 쓰지 마세요.

```bash
./deploy/lab/gen-certs.sh
docker compose -f docker-compose.yml -f deploy/lab/docker-compose.lab.yml up -d --build
# 스코프 172.30.0.0/24 allow → 대상 172.30.0.8/29 → quick 또는 standard 스캔
```

## 대시보드 (Phase 2, 3)

`docker compose up` 후 http://127.0.0.1:8080 에서 `.env`의 `ADMIN_TOKEN`으로 로그인합니다.

| 화면 | 기능 |
|---|---|
| Overview | 자산 수, 열린 포트, 심각도별 Finding 차트(막대를 누르면 필터된 Findings로 이동), 최근 변화 5건, 위험 Top 10 |
| Targets | IP/CIDR 등록(클라이언트 검증 + 서버 오류 코드 표시), 목록, 프로파일 선택 후 스캔 실행, 정기 스캔 on/off와 cron 설정(미리보기) |
| Scans | 잡 목록, WebSocket 실시간 진행률(단계별), 취소, 실패 사유와 단계 오류, 직전 스캔 대비 변화, 요약 리포트(HTML 미리보기, PDF 다운로드) |
| Assets | 호스트 목록(IP/CIDR 필터, 정렬, CSV 내보내기) → 상세(포트/서비스, 웹 엔드포인트, 인증서, 관련 Finding) |
| Findings | 심각도/상태/소스/호스트 필터, 정렬, 상태 변경(open/fixed/accepted + 메모), 증거 JSON, CSV 내보내기 |
| Changes | 변화 타임라인(날짜 → 스캔 단위), 유형·심각도·대상·IP·기간 필터, 기준선 숨기기 |
| Settings | 스코프 allow/deny 관리, 스캔 속도 기본값(상한 적용), 읽기 전용 정책 |

스크린샷: [docs/screenshots/](docs/screenshots/)

![overview](docs/screenshots/02-overview.png)

### Phase 3 기능 요약
- **변화 추적**: 스캔이 끝나면 같은 대상의 직전 성공 스캔과 비교해 `new_host`, `new_port`, `closed_port`, `new_finding`, `resolved_finding`, `version_changed`를 기록합니다. 사라진 open finding은 자동으로 `fixed`가 됩니다. 규칙: [D-034](docs/DECISIONS.md#d-034-변화는-스캔-종료-시-직전-성공-스캔-스냅샷과-diff해서-기록-d-026-대체)
- **위험 점수**: 0~100. 산식과 예시: [D-035](docs/DECISIONS.md#d-035-호스트-위험-점수-산식)
- **정기 스캔**: 대상별 cron(최소 1시간 간격, `SCHEDULE_TIMEZONE` 기준). beat가 1분마다 확인합니다.
- **내보내기**: Findings/Assets CSV(현재 필터 적용), 스캔 요약 리포트 PDF(worker가 스캔 직후 생성).
- **Slack 알림**(선택): `.env`에 `SLACK_WEBHOOK_URL`을 넣으면 새 Critical/High(`NOTIFY_MIN_SEVERITY`)가 생길 때 알립니다.

![changes](docs/screenshots/11-changes.png)

### API 타입 재생성
API를 바꾸면 프론트 타입을 다시 만들어야 합니다. 백엔드 테스트가 불일치를 잡습니다.
```bash
cd frontend/tools/openapi && npm ci && cd ../..
npm run gen:api     # openapi.json → src/api/schema.d.ts
```

### E2E (Playwright)
실행 중인 스택과 랩 네트워크를 대상으로 실제 스캐너가 돕니다.
```bash
docker compose -f docker-compose.yml -f deploy/lab/docker-compose.lab.yml up -d --build
cd frontend
E2E_ADMIN_TOKEN=<.env의 ADMIN_TOKEN> npx playwright test --project flow   # 스코프 → 대상 → 스캔 → 결과
E2E_ADMIN_TOKEN=<...> npx playwright test                                 # + phase3 + docs/screenshots 갱신
```
`phase3` 프로젝트는 재스캔 diff를 만들려고 랩 Redis 컨테이너(`aws-asm-lab-redis-1`, `E2E_LAB_REDIS_CONTAINER`로 변경 가능)를
`docker stop/start`로 잠시 멈춥니다. 그래서 E2E를 돌리는 셸에서 docker CLI를 쓸 수 있어야 합니다.

## 테스트

```bash
cd backend && . .venv/bin/activate
# PostgreSQL이 필요한 테스트용 DB
docker run -d --name asm-testdb -e POSTGRES_USER=asm -e POSTGRES_PASSWORD=test -e POSTGRES_DB=asm_test -p 127.0.0.1:55432:5432 postgres:16-alpine
TEST_DATABASE_URL=postgresql+psycopg://asm:test@127.0.0.1:55432/asm_test pytest
```
`TEST_DATABASE_URL`이 없으면 DB 테스트는 건너뛰고 순수 단위 테스트만 실행합니다.

## 현재 상태

Phase 3(변화 추적, 정기 스캔, 위험 점수, 내보내기, 알림)까지 완료했습니다. 로드맵은 [ARCHITECTURE.md §7](docs/ARCHITECTURE.md#7-phase-로드맵)에 있습니다.
