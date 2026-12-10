# AWS Attack Surface Management (ASM)

조직이 소유한 AWS 자산을 바깥에서 보이는 그대로 점검하는 웹 애플리케이션입니다.
열린 포트, 서비스와 버전, 웹 노출, TLS 상태, 취약점과 오설정을 찾아내고, 스캔할 때마다 무엇이 바뀌었는지 기록합니다.

> ⚠️ **소유하거나 명시적으로 승인받은 자산만 스캔하세요.** 스코프 allowlist 밖의 대상은 API와 워커 양쪽에서 거부됩니다.

![overview](docs/screenshots/02-overview.png)

**목차**
1. [주요 기능](#1-주요-기능)
2. [설치와 실행](#2-설치와-실행)
3. [사용 방법](#3-사용-방법)
4. [사용자와 권한](#4-사용자와-권한)
5. [AWS 계정 연동](#5-aws-계정-연동)
6. [API로 사용하기](#6-api로-사용하기)
7. [설정 레퍼런스 (.env)](#7-설정-레퍼런스-env)
8. [구현 사양](#8-구현-사양)
9. [개발과 테스트](#9-개발과-테스트)
10. [문제 해결](#10-문제-해결)

---

## 1. 주요 기능

| 영역 | 기능 |
|---|---|
| **스캔** | naabu(포트) → nmap(서비스/버전) → httpx(웹) → tlsx(TLS) → nuclei(취약점) → 내장 규칙 엔진. 프로파일은 quick, standard, deep 세 가지 |
| **스코프 강제** | allow/deny CIDR 규칙. API에서 한 번, 워커에서 IP 단위로 한 번 더 검사(이중 검사). 사설·예약 대역은 기본 거부 |
| **자산 관리** | 호스트별 포트·서비스·웹 엔드포인트·인증서·Finding, 0~100 위험 점수 |
| **Finding 관리** | 심각도, 상태(open/fixed/accepted), 메모, 증거 JSON. 다시 스캔했을 때 사라진 항목은 자동으로 fixed 처리 |
| **변화 추적** | 직전 스캔과 비교해 새 호스트, 새 포트, 닫힌 포트, 새 Finding, 해결된 Finding, 버전 변경을 기록 |
| **정기 스캔** | 대상별 cron(최소 1시간 간격) |
| **리포트와 내보내기** | 스캔 요약 리포트(HTML, PDF), Findings·Assets·감사 로그 CSV |
| **알림** | 새 Critical/High Finding이 생기면 Slack으로 알림(선택) |
| **AWS 연동** | 읽기 전용 AssumeRole로 공인 자산 수집, IP와 리소스 매핑, Security Group 노출과 실제 스캔 결과 비교, Prowler 결과 통합(선택) |
| **인증** | OIDC SSO(Keycloak 또는 Cognito), 비상용 break-glass 토큰 |
| **권한** | admin / operator / viewer 역할. 팀별 스코프로 볼 수 있는 대상을 제한 |
| **감사 로그** | 모든 변경 행위를 기록. 관리자 화면에서 검색하고 CSV로 내보내기 |

## 2. 설치와 실행

### 2.1 준비물
- Docker Engine과 Docker Compose v2
- 디스크 여유 약 5GB. worker 이미지에 스캐너와 Prowler가 들어 있어서 처음 빌드에 10~20분 걸립니다.
- 운영 배포는 스캐너 전용 EC2를 권장합니다. 절차는 [deploy/README.md](deploy/README.md)에 있습니다.

### 2.2 `.env` 만들기
```bash
cp .env.example .env
```
비밀값은 아래 명령으로 만든 임의 값을 넣습니다. `.env`는 커밋하지 않습니다.
```bash
python3 -c "import secrets; print(secrets.token_urlsafe(48))"
```

반드시 바꿔야 하는 값은 다음과 같습니다.

| 항목 | 설명 |
|---|---|
| `ADMIN_TOKEN` | 비상 접근 토큰(32자 이상) |
| `POSTGRES_PASSWORD`, `REDIS_PASSWORD` | DB와 Redis 비밀번호 |
| `OIDC_*` | SSO를 쓸 때 필요합니다. 아래 2.3 또는 [4장](#4-사용자와-권한)을 보세요. |

### 2.3 실행 방법 선택

**A. 기본 실행 (SSO 없이 비상 토큰으로만 로그인)**
```bash
docker compose up -d --build
```

**B. Keycloak SSO 포함 (권장 평가 구성)**

`.env`에 다음 값을 추가로 넣습니다.
```ini
OIDC_ISSUER=http://localhost:8080/idp/realms/asm
OIDC_JWKS_URL=http://keycloak:8080/idp/realms/asm/protocol/openid-connect/certs
OIDC_INITIAL_ADMINS=admin@asm.local
KEYCLOAK_ADMIN_PASSWORD=<임의 값>
KEYCLOAK_LAB_USER_PASSWORD=<임의 값, 테스트 사용자 공통 비밀번호>
# quay.io가 막힌 환경이면
# KEYCLOAK_IMAGE=keycloak/keycloak:26.4
```
```bash
docker compose --profile keycloak up -d --build
```

**C. 랩 포함 (의도적으로 취약한 테스트 서버 + 가짜 AWS)**

실제 자산 없이 전체 기능을 확인하는 구성입니다. 사설 대역 스캔이 허용되므로 운영 환경에서는 쓰지 마세요.
```bash
./deploy/lab/gen-certs.sh
```
```bash
docker compose -f docker-compose.yml -f deploy/lab/docker-compose.lab.yml --profile keycloak up -d --build
```
랩 대상은 `172.30.0.10`(웹), `172.30.0.11`(HTTP), `172.30.0.12`(Redis)이고, 가짜 AWS(moto) 서버가 함께 뜹니다.

### 2.4 접속 확인
- 대시보드: **http://localhost:8080**. `.env`의 `ASM_WEB_URL`과 같은 주소로 접속해야 SSO가 동작합니다(`127.0.0.1`은 안 됨).
- 헬스체크: `curl http://localhost:8080/readyz`
- API 문서(`ASM_ENV=dev`일 때만): http://localhost:8080/api/docs
- 대시보드는 기본적으로 `127.0.0.1`에만 열립니다. 원격 서버라면 SSH 터널(`ssh -L 8080:localhost:8080 <서버>`)이나 SSM 포트 포워딩으로 접속합니다.

### 2.5 중지와 정리
```bash
docker compose --profile keycloak down
```
데이터까지 지우려면 끝에 `-v`를 붙입니다. 랩 구성으로 띄웠다면 `-f` 옵션도 실행할 때와 같게 줍니다.

## 3. 사용 방법

### 3.1 기본 흐름
1. **로그인**: "SSO로 로그인"을 누르거나, IdP가 없으면 "비상 접근"에 `ADMIN_TOKEN`을 넣습니다.
2. **스코프 등록** (Settings → 스코프): 스캔해도 되는 대역을 `allow`로 추가합니다. 빼야 할 대역은 `deny`로 추가하며, deny가 항상 우선합니다.
3. **대상 등록** (Targets): IP 또는 CIDR(IPv4는 최대 /22)를 등록합니다. 스코프 밖이면 이유와 함께 거부됩니다.
4. **스캔 실행** (Targets → 스캔): 프로파일을 고릅니다.

   | 프로파일 | 포트 | nuclei | 용도 |
   |---|---|---|---|
   | quick | 큐레이션 약 100개 + 규칙 감시 포트 | 실행 안 함 | 빠른 노출 확인 |
   | standard | nmap 빈도 상위 1000개 + quick | 실행 | 기본값 |
   | deep | 1–65535 전체 | 실행 | 정기 심층 점검 |

5. **진행 확인** (Scans): 단계별 진행률이 실시간으로 표시됩니다. 취소할 수 있고, 끝나면 직전 스캔 대비 변화와 요약 리포트(HTML, PDF)를 볼 수 있습니다.
6. **결과 확인**
   - **Assets**: 호스트 목록(위험 점수순) → 상세(포트, 서비스, 웹, 인증서, Finding, AWS 리소스)
   - **Findings**: 심각도·상태·소스로 필터하고, 상태를 `fixed`나 `accepted`로 바꾸고 메모를 남깁니다. `accepted`로 바꾸면 위험 점수에서 빠집니다.
   - **Changes**: 날짜별·스캔별 변화 타임라인
   - **Overview**: 전체 요약, 심각도 차트, 최근 변화, 위험 Top 10
7. **정기 스캔** (Targets → 정기 스캔): cron 식과 프로파일을 지정합니다. 다음 실행 시각을 미리 볼 수 있습니다. 시간대는 `SCHEDULE_TIMEZONE`입니다.

### 3.2 화면 요약

| 화면 | 최소 역할 | 내용 |
|---|---|---|
| Overview | viewer | 자산 수, 열린 포트, 심각도별 Finding 차트, 최근 변화, 위험 Top 10 |
| Targets | viewer (등록·삭제·정기 스캔은 admin, 스캔 실행은 operator) | 대상 등록·목록·스캔·정기 스캔 |
| Scans | viewer (취소·리포트 재생성은 operator) | 잡 목록, 실시간 진행률, 변화, 리포트 |
| Assets | viewer | 호스트 목록과 상세, CSV |
| Findings | viewer (상태 변경은 operator) | 필터, 상태 변경, 증거, CSV |
| Changes | viewer | 변화 타임라인 |
| AWS | admin | 계정 등록, 연결 확인, 수집, Prowler, 수집 리소스 |
| Settings | viewer (변경은 admin) | 스코프 규칙(소유 팀), 스캔 속도 기본값 |
| Users & Teams | admin | 사용자 역할·팀 지정, 팀 관리 |
| Audit Log | admin | 감사 로그 검색, 상세, CSV |

화면별 스크린샷은 [docs/screenshots/](docs/screenshots/)에 있습니다.

### 3.3 Slack 알림 (선택)
`.env`에 `SLACK_WEBHOOK_URL`(https://hooks.slack.com/…)을 넣으면, 스캔에서 `NOTIFY_MIN_SEVERITY` 이상의 새 Finding이 생길 때 알림을 보냅니다. `PUBLIC_BASE_URL`을 넣으면 메시지에 대시보드 링크가 붙습니다.

## 4. 사용자와 권한

### 4.1 역할

| 역할 | 할 수 있는 일 |
|---|---|
| viewer (조회자) | 소속 팀 스코프 안의 대상·스캔·자산·Finding·변화 조회, CSV 내보내기 |
| operator (운영자) | viewer 권한 + 스캔 실행·취소, 리포트 재생성, Finding 상태 변경 |
| admin (관리자) | 전체: 대상·스코프·정기 스캔·설정·AWS 연동, 사용자·팀, 감사 로그. 팀 제한 없음 |

### 4.2 사용자 온보딩
1. 사용자가 SSO로 처음 로그인하면 **역할 없이** 등록되고 "권한이 없습니다" 화면이 나옵니다.
2. 관리자가 **Users & Teams**에서 역할과 팀을 지정합니다.
3. 첫 관리자는 다음 둘 중 하나로 만듭니다.
   - `OIDC_INITIAL_ADMINS`에 이메일을 넣어 둡니다. IdP가 `email_verified=true`로 준 경우에만, 첫 로그인 때 admin이 됩니다.
   - 비상 접근 토큰으로 로그인해서 직접 역할을 줍니다.
4. 비활성화한 사용자는 토큰이 유효해도 403으로 거부됩니다.

### 4.3 팀 스코프
- 팀이 볼 수 있는 범위는 **Settings → 스코프**에서 "소유 팀"을 지정한 allow 규칙입니다.
- admin이 아닌 사용자는 자기 팀 allow 범위 안에 있고 어떤 deny에도 걸리지 않는 대상·호스트·Finding만 보고 스캔할 수 있습니다. 범위 밖 객체는 404로 응답합니다(존재 여부를 숨김).
- 팀이 없는 사용자는 아무것도 보지 못합니다. 호스트 없는 AWS Finding(Prowler)은 관리자만 봅니다.

### 4.4 IdP 설정
- **Keycloak**(compose 옵션): realm `asm`, 공개 클라이언트 `asm-web`(PKCE S256), 액세스 토큰 audience `asm-api`. 테스트 사용자는 `asm-admin`(admin@asm.local), `asm-operator`, `asm-viewer`, `asm-newbie`이고, 비밀번호는 `KEYCLOAK_LAB_USER_PASSWORD`입니다. 관리 콘솔은 http://localhost:8081/idp/admin 입니다(127.0.0.1에만 열림). 운영에서는 `start-dev`와 내장 DB 대신 별도 구성이 필요합니다.
- **Amazon Cognito**: `OIDC_ISSUER=https://cognito-idp.<region>.amazonaws.com/<pool-id>`, `OIDC_AUDIENCE=<app client id>`, `OIDC_AUDIENCE_CLAIM=client_id`로 설정하고, `CSP_CONNECT_EXTRA`에 Cognito 도메인을 추가합니다. 자세한 절차는 [deploy/README.md §7.2](deploy/README.md)에 있습니다. **아직 실제 Cognito에서는 검증하지 않았습니다.**
- 다른 OIDC IdP도 같은 방식으로 붙일 수 있습니다. 요건은 RS256 등 비대칭 서명, JWKS 공개, PKCE를 지원하는 공개 클라이언트입니다.

### 4.5 비상 접근 (break-glass)
- IdP 장애에 대비한 경로입니다. 로그인 화면의 "비상 접근"에 `ADMIN_TOKEN`을 넣으면 admin 권한으로 들어갑니다.
- 사용 기록은 `auth.break_glass`로 감사 로그에 남습니다(IP당 15분에 한 번).
- 쓰지 않으려면 `BREAK_GLASS_ENABLED=false`로 끕니다. 이때는 `ADMIN_TOKEN`을 비워도 되지만 OIDC 설정이 필수입니다.

## 5. AWS 계정 연동

1. **대상 계정에 읽기 전용 역할 만들기**
   - CloudFormation 템플릿: [deploy/aws/asm-readonly-role.yaml](deploy/aws/asm-readonly-role.yaml)
   - 권한: [docs/aws-iam-policy.json](docs/aws-iam-policy.json)
   ```bash
   aws cloudformation deploy --template-file deploy/aws/asm-readonly-role.yaml --stack-name aws-asm-readonly \
     --capabilities CAPABILITY_NAMED_IAM \
     --parameter-overrides TrustedPrincipalArn=<ASM worker 역할 ARN> ExternalId=<AWS 화면에서 "생성"한 값>
   ```
   Prowler도 쓰려면 `EnableProwler=true`를 추가합니다(SecurityAudit, ViewOnlyAccess 권한).
2. **worker에 AssumeRole 자격 증명 주기**
   - 권장: 스캐너 EC2의 인스턴스 프로파일. 키를 저장하지 않고, IMDSv2 hop limit은 2 이상이어야 합니다.
   - 그 외 환경: `.env`의 `AWS_ACCESS_KEY_ID` 등. 이 키는 worker에만 전달되며 `sts:AssumeRole` 권한만 있으면 됩니다.
3. **대시보드 AWS 화면**에서 계정 등록(계정 ID, 역할 ARN, ExternalId, 리전) → 연결 확인 → 지금 수집 순서로 진행합니다. 정기 수집도 설정할 수 있습니다.

수집 결과는 다음과 같이 쓰입니다.
- **수집 대상**: EC2 공인 IP/EIP, ELB/ALB/NLB, CloudFront, API Gateway, RDS(PubliclyAccessible), S3 공개 여부, Route53 레코드, Security Group 인바운드 규칙
- **매핑**: Assets에 공인 IP별 계정·리전·리소스 유형·ARN·태그가 표시됩니다. IP는 전용(EC2, EIP, NLB EIP), 유동(ALB, RDS), DNS로 구분합니다.
- **자동 등록**(계정별 옵션, 기본 꺼짐): 전용 IP만 /32 스코프와 대상으로 등록합니다. IP가 사라지면 스코프를 해제합니다.
- **상관 분석**: SG가 0.0.0.0/0에 열려 있고 스캔에서도 열려 있으면 "확인된 노출"이 되고, 관련 Finding 심각도가 한 단계 올라갑니다. 스캔에서 열리지 않았으면 "잠재 노출"입니다.
- **Prowler**(계정별 옵션): FAIL 결과를 Findings(`source=prowler`)에 통합합니다.

실제 AWS 없이 확인하려면 랩 구성(2.3 C)에서 moto 데이터를 넣습니다.
```bash
docker compose -f docker-compose.yml -f deploy/lab/docker-compose.lab.yml exec worker python scripts/lab_seed_aws.py
```
그다음 AWS 화면에서 계정 `123456789012`, 역할 `arn:aws:iam::123456789012:role/asm-lab`, ExternalId는 아무 값, 리전 `us-east-1`로 등록합니다.

## 6. API로 사용하기

모든 API는 `/api/v1` 아래에 있고 `Authorization: Bearer <토큰>`이 필요합니다. 토큰은 IdP가 발급한 액세스 토큰이나 비상 접근 토큰입니다.
```bash
export ASM=http://localhost:8080 TOKEN=<액세스 토큰 또는 ADMIN_TOKEN>
H="Authorization: Bearer $TOKEN"

# 스코프 → 대상 → 스캔
curl -s -H "$H" -H 'Content-Type: application/json' -d '{"cidr":"203.0.113.0/24","type":"allow"}' $ASM/api/v1/scope
curl -s -H "$H" -H 'Content-Type: application/json' -d '{"value":"203.0.113.0/28","label":"prod-web"}' $ASM/api/v1/targets
curl -s -H "$H" -H 'Content-Type: application/json' -d '{"target_id":1,"profile":"quick"}' $ASM/api/v1/scans
curl -s -H "$H" $ASM/api/v1/scans/1

# 결과
curl -s -H "$H" "$ASM/api/v1/hosts?sort=risk"
curl -s -H "$H" "$ASM/api/v1/findings?severity=critical&severity=high&status=open"
curl -s -H "$H" -o findings.csv "$ASM/api/v1/export/findings.csv?status=open"
```

주요 엔드포인트는 다음과 같습니다.

| 경로 | 용도 |
|---|---|
| `/scope`, `/targets`, `/targets/{id}/schedule` | 스코프, 대상, 정기 스캔 |
| `/scans`, `/scans/{id}/cancel`, `/scans/{id}/report.pdf` | 스캔과 리포트 |
| `/ws/scans/{id}` | 진행률 WebSocket |
| `/hosts`, `/findings`, `/changes`, `/overview` | 결과 조회 |
| `/export/findings.csv`, `/export/hosts.csv`, `/export/audit.csv` | CSV 내보내기 |
| `/aws/accounts`, `/aws/jobs`, `/aws/resources` | AWS 연동 |
| `/users`, `/teams`, `/audit-logs` | 사용자·팀·감사(admin) |
| `/me`, `/auth/config` | 현재 사용자, 로그인 설정(공개) |

- 전체 목록과 필터 사양: [docs/ARCHITECTURE.md §4.6](docs/ARCHITECTURE.md), dev 모드의 `/api/docs`, [frontend/openapi.json](frontend/openapi.json)
- 검증 실패는 422 `{code, message}`로 응답합니다. 코드는 `invalid_format`, `host_bits_set`, `range_too_large`, `non_public_range`, `scope_not_allowed`, `scope_denied`, `scope_too_broad`입니다.
- 권한이 부족하면 403, 팀 범위 밖이면 404를 돌려줍니다.

## 7. 설정 레퍼런스 (.env)

전체 목록과 설명은 [.env.example](.env.example)에 있습니다.

| 구분 | 변수 | 기본값 | 설명 |
|---|---|---|---|
| 실행 | `ASM_ENV` | `dev` | `prod`면 API 문서 비활성화 |
| | `FRONTEND_BIND` / `FRONTEND_PORT` | `127.0.0.1` / `8080` | 대시보드 노출 주소 |
| 인증 | `OIDC_ISSUER` | – | 토큰 `iss`와 정확히 같은 IdP 공개 주소 |
| | `OIDC_JWKS_URL` | discovery | API 컨테이너에서 닿는 JWKS 주소 |
| | `OIDC_AUDIENCE` / `OIDC_AUDIENCE_CLAIM` | `asm-api` / `aud` | Cognito는 `<client id>` / `client_id` |
| | `OIDC_CLIENT_ID` / `OIDC_SCOPE` | `asm-web` / `openid profile email` | 대시보드 공개 클라이언트 |
| | `OIDC_INITIAL_ADMINS` | – | 첫 로그인 때 admin으로 만들 이메일(콤마 구분) |
| | `CSP_CONNECT_EXTRA` | – | 외부 IdP 주소(CSP connect-src에 추가) |
| | `ADMIN_TOKEN` / `BREAK_GLASS_ENABLED` | – / `true` | 비상 접근 |
| Keycloak | `ASM_WEB_URL`, `KEYCLOAK_IMAGE`, `KEYCLOAK_ADMIN_*`, `KEYCLOAK_LAB_USER_PASSWORD`, `KEYCLOAK_ADMIN_PORT` | | `--profile keycloak` 전용 |
| 스캔 정책 | `SCAN_MAX_IPV4_PREFIX` / `SCAN_MAX_IPV6_PREFIX` | `22` / `120` | 한 대상의 최대 크기 |
| | `SCAN_ALLOW_PRIVATE` | `false` | 사설·예약 대역 허용(랩 전용) |
| 속도 | `NAABU_RATE` / `NAABU_CONCURRENCY` | `300` / `25` | 포트 스캔 pps, 동시성 |
| | `NUCLEI_RATE_LIMIT` / `NUCLEI_CONCURRENCY` | `50` / `10` | nuclei 초당 요청, 동시성 |
| | `NAABU_SCAN_TYPE` | `c` | `c`=TCP connect, `s`=SYN(NET_RAW 필요) |
| nuclei | `NUCLEI_EXCLUDE_TAGS` | `intrusive,dos,fuzz` | 이 세 태그가 빠지면 실행을 거부 |
| | `NUCLEI_KEEP_INFO_TAGS` | `panel,eol` | 보관할 info 결과 태그 |
| | `NUCLEI_AUTO_UPDATE_TEMPLATES` | `true` | 워커 기동 시 템플릿 업데이트 |
| 정기·알림 | `SCHEDULE_TIMEZONE` | `Asia/Seoul` | cron 해석 시간대 |
| | `SLACK_WEBHOOK_URL`, `NOTIFY_MIN_SEVERITY`, `PUBLIC_BASE_URL` | – / `high` / – | Slack 알림 |
| AWS | `AWS_ACCESS_KEY_ID` 등, `AWS_STS_REGION` | – / `us-east-1` | worker 전용 |
| | `PROWLER_TIMEOUT_S` | `7200` | Prowler 최대 실행 시간 |
| DB | `POSTGRES_DB`, `POSTGRES_USER`, `POSTGRES_PASSWORD`, `REDIS_PASSWORD` | | |

스캔 속도는 Settings 화면에서도 바꿀 수 있습니다. 다만 `.env` 값이 상한이라 그보다 높게 올릴 수는 없습니다.

## 8. 구현 사양

### 8.1 기술 스택

| 영역 | 사용 기술 |
|---|---|
| 백엔드 | Python 3.12, FastAPI, SQLAlchemy 2, Alembic, Pydantic v2, PyJWT[crypto] |
| 작업 큐 | Celery + Redis 7 (worker, beat) |
| DB | PostgreSQL 16 (`inet`/`cidr` 연산자로 스코프 계산) |
| 프론트엔드 | React 19, TypeScript, Vite, Tailwind CSS 4, TanStack Query, Recharts, oidc-client-ts, openapi-fetch(OpenAPI 생성 타입) |
| 스캐너 | naabu v2.8.0, nmap 7.94, httpx v1.13.1, tlsx v1.5.2, nuclei v3.11.1 (소스 빌드, 버전 고정) |
| AWS | boto3, Prowler 5.54.0(별도 venv) |
| 리포트 | WeasyPrint(HTML → PDF) |
| 웹 서버 | nginx-unprivileged (정적 파일, `/api`·`/idp` 프록시, CSP) |
| IdP(선택) | Keycloak 26.4 |

### 8.2 컨테이너 구성

| 서비스 | 역할 |
|---|---|
| `frontend` | nginx. 대시보드 정적 파일, `/api` → api, `/idp` → keycloak 프록시. 외부에 노출되는 유일한 포트 |
| `api` | FastAPI. 기동 시 `alembic upgrade head` 실행 |
| `worker` | Celery. 스캐너 실행, AWS 수집, Prowler, PDF 생성 |
| `beat` | Celery beat. 1분마다 정기 스캔·수집 확인, 멈춘 잡 정리 |
| `postgres`, `redis` | 내부 네트워크 전용 |
| `keycloak` | `--profile keycloak`일 때만 실행 |

랩 오버레이(`deploy/lab/docker-compose.lab.yml`)는 `lab-web`, `lab-http`, `lab-redis`, `moto`를 추가합니다.

### 8.3 스캔 파이프라인
```
요청 → API 스코프 검사(1차) → 큐 → 워커 스코프 검사(2차, IP 단위)
  → ① naabu(포트) → ② nmap -sT -sV(서비스) → ③ httpx(웹) / ④ tlsx(TLS)
  → ⑤ nuclei(standard·deep만) → ⑥ 규칙 엔진 → ⑦ 위험 점수 → ⑧ 저장(upsert) → ⑨ 직전 스캔과 diff
```
- 외부 명령은 인자 리스트로만 실행합니다(`shell=True` 없음). 대상은 `ipaddress`로 파싱한 값만 stdin이나 임시 파일로 넘깁니다.
- nuclei는 `intrusive`, `dos`, `fuzz` 태그를 항상 제외하고, 비대화형(`-ni`)으로 실행하며 원본 요청·응답은 저장하지 않습니다(`-omit-raw`).
- 진행률은 Redis에 단계별로 기록하고 WebSocket으로 전달합니다. 취소는 단계 사이에서 확인하는 협조적 방식입니다. 워커가 죽으면 beat가 `failed(worker_lost)`로 정리합니다.
- 스캔 상태: `queued`, `running`, `succeeded`, `partial`(일부 단계 실패), `failed`, `cancelled`

### 8.4 내장 규칙 ([backend/app/rules/default.yaml](backend/app/rules/default.yaml))

| 규칙 | 심각도 | 조건 |
|---|---|---|
| exposed-database | critical | 3306, 5432, 1433, 1521, 6379, 11211, 27017, 9200 노출 |
| exposed-container-orchestration | critical | 2375, 2376, 10250, 6443 노출 |
| exposed-remote-admin | high | 22, 3389, 5900 노출 |
| admin-panel-exposed | high | nuclei `panel` 태그 결과(관리 콘솔 노출) |
| weak-tls-version | medium | SSL 3.0, TLS 1.0/1.1 지원 |
| certificate-expired | medium | 인증서 만료 |
| certificate-expiring-soon | low | 30일 이내 만료 |
| certificate-self-signed | low | 자체 서명 |
| http-only | low | HTTPS 없이 HTTP만 제공 |

### 8.5 위험 점수 (0–100)
```
raw   = Σ(open Finding 심각도 가중치) + min(30, Σ 열린 포트 노출 가중치)
score = max(최고 심각도 바닥값, round(100 × (1 − e^(−raw/40))))
```
- 심각도 가중치와 바닥값: Critical 40/70, High 20/50, Medium 8/25, Low 3/5
- 포트 노출 가중치: 민감 포트(DB, 캐시, 원격 관리 등) 10, 웹 포트 1, 그 밖의 포트 3
- 자세한 근거와 예시: [DECISIONS.md D-035](docs/DECISIONS.md)

### 8.6 인증·인가
- **토큰 검증**: 비대칭 알고리즘만 허용합니다(HS*와 none은 거부). `iss`는 정확히 일치해야 하고, `aud`(또는 Cognito `client_id`), `exp`, `iat`, `sub`를 확인하며 시계 오차는 30초까지 허용합니다. JWKS는 10분 동안 캐시하고, 모르는 kid가 오면 한 번 다시 받아옵니다.
- **사용자**: (issuer, sub)로 식별해 앱 DB에 자동 등록합니다. 역할과 팀은 IdP가 아니라 앱 DB에서 관리합니다.
- **엔드포인트 권한**: 라우트마다 `require_role("viewer" | "operator" | "admin")`을 적용합니다. 권한 매트릭스(역할 × 엔드포인트 52개)는 테스트로 고정되어 있습니다.
- **팀 가시성**: PostgreSQL `inet <<= cidr` 조건을 쿼리에 붙여 DB 단계에서 거릅니다.
- **프론트엔드**: Authorization Code + PKCE(S256), 토큰은 sessionStorage에 두고 자동 갱신합니다.

### 8.7 보안 설계 요약
- 스코프 이중 검사, 사설·예약 대역 기본 거부, 대상 크기 상한
- 보수적인 기본 속도 제한과 설정 상한
- 비밀값은 `.env`로만 관리하고 AWS 자격 증명은 worker에만 전달
- 대시보드는 기본적으로 로컬에서만 열림. DB, Redis, Keycloak 관리 콘솔은 외부에 노출하지 않음
- 엄격한 CSP, 리포트 HTML은 sandbox로 표시
- 모든 변경 행위를 감사 로그(`audit_logs`)에 기록: 행위자, 인증 방식, IP, 대상, 변경 전후 값
- 상세: [docs/ARCHITECTURE.md §6](docs/ARCHITECTURE.md)

### 8.8 저장소 구조
```
backend/
  app/api/routes/   REST·WebSocket 라우트
  app/core/         설정, 인증(security.py), 스코프 검증, cron, 위험 점수
  app/scanners/     naabu·nmap·httpx·tlsx·nuclei 실행과 파서
  app/rules/        규칙 엔진과 기본 규칙(YAML)
  app/aws/          AWS 수집·매핑·상관 분석·Prowler
  app/services/     스캔 요청, 감사 로그, 팀 가시성, 알림
  app/worker/       Celery 태스크, 스캔 파이프라인, diff, beat 스케줄
  migrations/       Alembic
  tests/            pytest
frontend/
  src/pages/        화면
  src/auth/         OIDC·break-glass 인증
  src/api/          API 클라이언트와 생성 타입(schema.d.ts)
  e2e/              Playwright
deploy/
  lab/              랩 오버레이와 인증서 스크립트
  keycloak/         realm 설정
  aws/              읽기 전용 역할 CloudFormation
docs/               아키텍처, 설계 결정, 스크린샷
```

## 9. 개발과 테스트

### 9.1 로컬 개발
```bash
cd backend && python3.12 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt -r requirements-dev.txt
uvicorn app.main:app --reload    # DATABASE_URL, REDIS_URL, ADMIN_TOKEN(또는 OIDC_*) 환경 변수 필요
```
```bash
cd frontend && npm ci && npm run dev    # Vite dev server가 /api를 localhost:8000으로 프록시
```

### 9.2 백엔드 테스트
```bash
docker run -d --name asm-testdb -e POSTGRES_USER=asm -e POSTGRES_PASSWORD=test -e POSTGRES_DB=asm_test -p 127.0.0.1:55432:5432 postgres:16-alpine
```
```bash
cd backend && . .venv/bin/activate && TEST_DATABASE_URL=postgresql+psycopg://asm:test@127.0.0.1:55432/asm_test pytest && ruff check .
```
`TEST_DATABASE_URL`이 없으면 DB 테스트는 건너뛰고 순수 단위 테스트만 실행합니다.

### 9.3 E2E (Playwright)
랩 + Keycloak 구성(2.3 B, C)을 띄운 상태에서 실행합니다. 실제 스캐너가 돌기 때문에 전체 실행에 약 8분 걸립니다.
```bash
cd frontend && npm ci && npx playwright install chromium
```
```bash
E2E_ADMIN_TOKEN=<ADMIN_TOKEN> E2E_LAB_PASSWORD=<KEYCLOAK_LAB_USER_PASSWORD> npx playwright test
```
- 프로젝트는 `flow`(기본 흐름), `phase3`(리포트·diff·정기 스캔), `phase4`(AWS, moto), `phase5`(SSO·역할·팀), `screenshots`(문서 스크린샷 갱신)입니다. `--project flow`처럼 골라서 돌릴 수 있습니다.
- 기본 주소는 `http://localhost:8080`이고 `E2E_BASE_URL`로 바꿉니다.
- `phase3`는 랩 Redis 컨테이너를 `docker stop/start`하므로 docker CLI가 필요합니다.

### 9.4 API 타입 재생성
API를 바꾸면 프론트엔드 타입을 다시 만들어야 합니다. 타입이 맞지 않으면 백엔드 테스트가 실패합니다.
```bash
cd frontend/tools/openapi && npm ci && cd ../.. && npm run gen:api
```

## 10. 문제 해결

| 증상 | 원인과 해결 |
|---|---|
| SSO 버튼을 눌러도 오류가 나거나 반응이 없음 | 주소창이 `ASM_WEB_URL`(기본 `http://localhost:8080`)과 같은지 확인하세요. `127.0.0.1`로 접속하면 issuer와 CSP가 맞지 않습니다. |
| 로그인은 되는데 "권한이 없습니다" | 아직 역할이 없는 사용자입니다. 관리자가 Users & Teams에서 역할을 지정하면 됩니다. |
| viewer/operator에게 아무것도 안 보임 | 사용자에게 팀이 없거나, 그 팀을 소유 팀으로 지정한 allow 스코프가 없습니다. |
| Keycloak 비밀번호를 바꿨는데 반영이 안 됨 | realm은 처음 시작할 때만 가져옵니다. `docker volume rm aws-asm_keycloak-data`로 볼륨을 지우고 다시 띄우세요. |
| Keycloak 이미지를 못 받음 | quay.io가 막힌 환경입니다. `KEYCLOAK_IMAGE=keycloak/keycloak:26.4`로 바꾸세요. |
| 대상 등록 시 `non_public_range` | 사설 대역입니다. 랩에서만 `SCAN_ALLOW_PRIVATE=true`를 쓰세요(랩 오버레이는 자동으로 켬). |
| 대상 등록 시 `scope_not_allowed` / `scope_denied` | 먼저 allow 스코프에 포함시키거나 deny 규칙을 확인하세요. |
| nuclei 단계 실패 | `NUCLEI_EXCLUDE_TAGS`에 intrusive, dos, fuzz가 모두 있는지 확인하세요. 템플릿 업데이트에는 GitHub 접근이 필요합니다. |
| AWS 연결 확인 실패 | worker 자격 증명, 역할 신뢰 정책의 TrustedPrincipalArn, ExternalId를 확인하세요. EC2라면 IMDSv2 hop limit이 2 이상이어야 합니다. |

## 검증 범위
- 로컬 Keycloak과 moto(가짜 AWS) 랩에서 백엔드 테스트, 실제 스캐너를 쓰는 E2E로 검증했습니다.
- **실제 AWS 계정과 Amazon Cognito에서는 아직 검증하지 않았습니다.**

## 더 읽을거리
- 아키텍처와 데이터 모델: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- 설계 결정 기록: [docs/DECISIONS.md](docs/DECISIONS.md)
- EC2 배포, AWS 연동, SSO 설정: [deploy/README.md](deploy/README.md)
