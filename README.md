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

- 대시보드: http://localhost:8080 (`ASM_WEB_URL`과 같은 주소로 접속). SSO(OIDC)로 로그인하고, IdP가 없으면 '비상 접근'에 ADMIN_TOKEN을 넣습니다.
- SSO까지 한 번에 보려면 Keycloak 옵션: `.env`에서 Keycloak 관련 값을 채우고 `docker compose --profile keycloak up -d --build` → 아래 [인증과 권한](#인증과-권한-phase-5)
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

`docker compose up` 후 http://localhost:8080 에서 SSO(또는 비상 접근 토큰)로 로그인합니다.

| 화면 | 기능 |
|---|---|
| Overview | 자산 수, 열린 포트, 심각도별 Finding 차트(막대를 누르면 필터된 Findings로 이동), 최근 변화 5건, 위험 Top 10 |
| Targets | IP/CIDR 등록(클라이언트 검증 + 서버 오류 코드 표시), 목록, 프로파일 선택 후 스캔 실행, 정기 스캔 on/off와 cron 설정(미리보기) |
| Scans | 잡 목록, WebSocket 실시간 진행률(단계별), 취소, 실패 사유와 단계 오류, 직전 스캔 대비 변화, 요약 리포트(HTML 미리보기, PDF 다운로드) |
| Assets | 호스트 목록(IP/CIDR·AWS 계정 필터, AWS 배지, 정렬, CSV 내보내기) → 상세(AWS 리소스·SG 노출 판정, 포트/서비스, 웹 엔드포인트, 인증서, 관련 Finding) |
| Findings | 심각도/상태/소스(rule, nuclei, tlsx, aws, prowler)/호스트 필터, 호스트 없는 Prowler 결과는 AWS 리소스로 표시, 정렬, 상태 변경(open/fixed/accepted + 메모), 증거 JSON, CSV 내보내기 |
| Changes | 변화 타임라인(날짜 → 스캔 단위), 유형·심각도·대상·IP·기간 필터, 기준선 숨기기 |
| AWS | 계정 등록(역할 ARN, ExternalId 생성, 리전, 자동 등록/Prowler 옵션), 연결 확인, 지금 수집, Prowler 실행, 정기 수집, 작업 이력, 수집된 리소스(계정·유형·리전·퍼블릭 필터) |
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

### Phase 4: AWS 연동
1. 수집 대상 계정에 읽기 전용 역할을 만듭니다: [deploy/aws/asm-readonly-role.yaml](deploy/aws/asm-readonly-role.yaml) (권한: [docs/aws-iam-policy.json](docs/aws-iam-policy.json)).
   ```bash
   aws cloudformation deploy --template-file deploy/aws/asm-readonly-role.yaml --stack-name aws-asm-readonly \
     --capabilities CAPABILITY_NAMED_IAM \
     --parameter-overrides TrustedPrincipalArn=<ASM worker 역할 ARN> ExternalId=<AWS 화면의 "생성" 값>
   ```
   Prowler까지 쓰려면 `EnableProwler=true`를 추가합니다(SecurityAudit, ViewOnlyAccess).
2. ASM worker에 AssumeRole을 할 자격 증명을 줍니다. 권장은 스캐너 EC2의 인스턴스 프로파일(키 저장 없음)이고, 아니면 `.env`의 `AWS_ACCESS_KEY_ID` 등(worker에만 전달). 자세한 것은 [deploy/README.md](deploy/README.md#6-aws-연동-phase-4).
3. 대시보드 **AWS** 화면에서 계정 등록 → 연결 확인 → 지금 수집.

- **수집**: EC2 공인 IP/EIP, ELB/ALB/NLB, CloudFront, API Gateway, RDS(PubliclyAccessible), S3 공개 여부, Route53 레코드, Security Group 인바운드 규칙.
- **매핑**: 공인 IP ↔ 리소스(ARN, 태그, SG). Assets에 계정·리전·유형·태그가 표시됩니다. IP 구분: 전용(EC2, EIP, NLB EIP) / 유동(ALB, RDS) / DNS(Route53). [D-042](docs/DECISIONS.md#d-042-수집-범위와-공인-ip의-성격)
- **자동 등록**(옵션): 전용 IP만 /32 스코프와 대상으로 등록하고, IP가 사라지면 스코프를 해제합니다(반납한 EIP는 남의 것이 될 수 있음). [D-044](docs/DECISIONS.md#d-044-전용-ip-자동-등록-계정별-옵션-기본-꺼짐)
- **상관 분석**: SG가 0.0.0.0/0에 열었고 스캔에서도 열림 → "확인된 노출"(관련 Finding 심각도 한 단계 상향), 스캔에서는 열리지 않음 → "잠재 노출". [D-045](docs/DECISIONS.md#d-045-security-group--스캔-결과-상관-분석)
- **Prowler**(옵션): worker의 별도 venv에서 실행, FAIL 결과를 Findings(`source=prowler`)에 통합. [D-047](docs/DECISIONS.md#d-047-prowler-선택-계정별-opt-in-기본-꺼짐)
- **랩**: 실제 AWS 없이 moto 서버로 확인합니다.
  ```bash
  docker compose -f docker-compose.yml -f deploy/lab/docker-compose.lab.yml exec worker python scripts/lab_seed_aws.py
  # AWS 화면: 계정 123456789012, 역할 arn:aws:iam::123456789012:role/asm-lab, ExternalId 아무 값, 리전 us-east-1
  ```

![aws](docs/screenshots/16-asset-aws.png)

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
E2E_ADMIN_TOKEN=<...> E2E_LAB_PASSWORD=<.env의 KEYCLOAK_LAB_USER_PASSWORD> npx playwright test
#   + phase3 + phase4(AWS, moto) + phase5(Keycloak SSO, 역할·팀) + docs/screenshots 갱신
```
phase5는 Keycloak 옵션(`--profile keycloak`)과 `.env`의 OIDC 값이 필요합니다. 기본 주소는 `http://localhost:8080`(`E2E_BASE_URL`)입니다.
`phase3` 프로젝트는 재스캔 diff를 만들려고 랩 Redis 컨테이너(`aws-asm-lab-redis-1`, `E2E_LAB_REDIS_CONTAINER`로 변경 가능)를
`docker stop/start`로 잠시 멈춥니다. 그래서 E2E를 돌리는 셸에서 docker CLI를 쓸 수 있어야 합니다.

## 인증과 권한 (Phase 5)

| 역할 | 할 수 있는 일 |
|---|---|
| viewer (조회자) | 소속 팀 스코프 안의 대상·스캔·자산·Finding·변화 조회, CSV 내보내기 |
| operator (운영자) | viewer + 스캔 실행·취소, 리포트 재생성, Finding 상태 변경 |
| admin (관리자) | 전체: 대상·스코프·정기 스캔·설정·AWS 연동, 사용자·팀, 감사 로그 |

1. SSO로 처음 로그인한 사용자는 역할 없이 등록됩니다("권한이 없습니다" 화면).
2. 관리자가 **Users & Teams**에서 역할과 팀을 지정합니다. 첫 관리자는 `OIDC_INITIAL_ADMINS`(검증된 이메일) 또는 비상 접근 토큰으로 만듭니다.
3. 팀의 가시 범위는 **Settings → 스코프**에서 "소유 팀"을 지정한 allow 규칙입니다. deny 규칙에 걸리는 것과 호스트 없는 AWS finding은 관리자만 봅니다.
4. **Audit Log** 화면(관리자)에서 사용자·행위·기간으로 검색하고 CSV로 내보냅니다.

Keycloak 옵션(랩): realm `asm`, 사용자 `asm-admin`(admin@asm.local), `asm-operator`, `asm-viewer`, `asm-newbie`, 비밀번호는 `.env`의 `KEYCLOAK_LAB_USER_PASSWORD`.
Cognito 등 다른 IdP 설정은 [deploy/README.md §7](deploy/README.md#7-sso-oidc-phase-5). 결정 근거는 [DECISIONS.md D-049~D-053](docs/DECISIONS.md).

## 테스트

```bash
cd backend && . .venv/bin/activate
# PostgreSQL이 필요한 테스트용 DB
docker run -d --name asm-testdb -e POSTGRES_USER=asm -e POSTGRES_PASSWORD=test -e POSTGRES_DB=asm_test -p 127.0.0.1:55432:5432 postgres:16-alpine
TEST_DATABASE_URL=postgresql+psycopg://asm:test@127.0.0.1:55432/asm_test pytest
```
`TEST_DATABASE_URL`이 없으면 DB 테스트는 건너뛰고 순수 단위 테스트만 실행합니다.

## 현재 상태

Phase 5(OIDC 로그인, 역할·팀, 팀 스코프, 감사 로그 화면)까지 완료했습니다. AWS 연동은 moto 랩으로만, OIDC는 로컬 Keycloak으로만 검증했고 실제 AWS 계정과 Cognito에서는 아직 돌려보지 않았습니다. 로드맵은 [ARCHITECTURE.md §7](docs/ARCHITECTURE.md#7-phase-로드맵)에 있습니다.
