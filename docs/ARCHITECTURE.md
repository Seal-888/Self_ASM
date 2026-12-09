# AWS ASM 아키텍처

우리 조직이 소유한 AWS 자산의 **외부 공격표면**을 점검하고, 시간에 따른 변화를 추적하는 웹 애플리케이션이다.
사용자가 대시보드에 IP 또는 CIDR을 입력하면 스캔 파이프라인이 열린 포트, 서비스와 버전, 웹 노출, TLS 상태,
알려진 취약점과 오설정을 수집한다. 결과는 정규화해서 저장하고, 이전 스캔과 비교한다.

설계 결정의 근거는 [DECISIONS.md](DECISIONS.md)에 있다.

---

## 1. 구성 요소

```mermaid
flowchart LR
    U[사용자 브라우저] -->|HTTPS / 127.0.0.1:8080| FE

    subgraph net_frontend[frontend network]
      FE[frontend<br/>nginx + React SPA]
    end

    subgraph net_backend[backend network]
      API[api<br/>FastAPI]
      W[worker<br/>Celery + 스캐너 바이너리]
      BEAT[beat<br/>Celery beat]
      PG[(postgres 16)]
      R[(redis 7)]
    end

    FE -->|/api, /healthz, /readyz| API
    API --> PG
    API -->|잡 enqueue, 진행률 조회| R
    BEAT -->|정기 스캔 enqueue| R
    R --> W
    W --> PG
    W -->|진행률 기록| R
    W -->|naabu / nmap / httpx / tlsx / nuclei| INET((대상 IP<br/>인터넷))
    W -->|AssumeRole 읽기 전용<br/>Describe/List, Prowler| AWS((대상 AWS 계정))
```

| 서비스 | 역할 | 노출 |
|---|---|---|
| frontend | React SPA 제공, `/api`를 api로 리버스 프록시, 보안 헤더 | 호스트 `127.0.0.1:8080`만 |
| api | 입력 검증, 스코프 검사(1차), 잡 생성, 결과 조회, 인증 | 내부 |
| worker | 스캔 파이프라인 실행, 스코프 재검사(2차), 결과 정규화와 저장, diff, PDF 리포트(WeasyPrint), Slack 알림, AWS 수집·상관 분석·Prowler(Phase 4). **AWS 자격 증명은 worker에만** | 내부 (외부로 나가는 스캔 트래픽, Slack 웹훅, AWS API만) |
| beat | 1분 tick: 정기 스캔(D-036), AWS 정기 수집, 멈춘 스캔·AWS 작업 정리(D-032) | 내부 |
| postgres | 자산, 결과, 이력 저장 | 내부 |
| redis | Celery 브로커, 결과 백엔드, 스캔 진행률 | 내부 (requirepass) |

**실행 위치 (권장)**: 우리 AWS 계정의 스캐너 전용 EC2 (Ubuntu 24.04, 별도 VPC).
출발지 IP가 고정되므로 대상 측 로그에서 스캐너 트래픽을 식별하기 쉽다.
대시보드는 SSH 터널(또는 SSM 포트 포워딩)로만 접근한다.

---

## 2. 백엔드 코드 구조

```
backend/
├── app/
│   ├── main.py              # create_app(): 라우터 조립, prod에서 /api/docs 비활성화
│   ├── core/
│   │   ├── config.py        # Settings (pydantic-settings). 약한 ADMIN_TOKEN이면 기동 실패
│   │   ├── security.py      # get_current_principal, Principal, require_roles  ← 인증 단일 진입점
│   │   ├── scope.py         # 입력 검증 + allow/deny 판정 (API와 Worker가 공유)
│   │   ├── risk.py          # 호스트 위험 점수 산식 (D-035)
│   │   └── cron.py          # cron 파싱/검증/다음 실행 계산 (D-036)
│   ├── api/
│   │   ├── router.py        # /api/v1 라우터: 라우터 레벨 Depends(get_current_principal)
│   │   ├── routes/          # health(공개), me, scope, targets(+schedule), scans(+WS, report), assets(hosts, findings), overview(changes), exports(CSV), settings
│   │   ├── schemas.py       # 요청/응답 모델
│   │   └── deps.py          # DB, Redis, 요청자 IP
│   ├── db/                  # Base(naming convention), 세션
│   ├── models/              # SQLAlchemy 모델 (inet/cidr, VARCHAR+CHECK enum)
│   ├── services/
│   │   ├── audit.py         # 감사 로그 헬퍼
│   │   ├── scan_requests.py # 스캔 요청 공통 로직 (API·scheduler 공유, D-037)
│   │   ├── notify.py        # Slack 웹훅 (D-040)
│   │   └── aws_refs.py      # 호스트·finding 응답에 붙일 AWS 리소스 요약
│   ├── aws/                 # Phase 4 (D-041~047)
│   │   ├── session.py       # 입력 검증, AssumeRole(ExternalId), GetCallerIdentity
│   │   ├── collector.py     # boto3 수집기 (서비스·리전 단위 오류 격리)
│   │   ├── store.py         # 저장·IP 매핑·비활성화·자동 등록/해제
│   │   ├── correlate.py     # SG 인터넷 개방 × 스캔 결과 → 확인된/잠재 노출, 심각도 상향
│   │   ├── prowler.py       # Prowler 실행(별도 venv)·OCSF 파싱·저장
│   │   └── jobs.py          # 작업 생성·실행·정기 수집·멈춘 작업 정리
│   ├── reports/             # 스캔 요약 리포트 HTML 렌더링, PDF 변환 (D-039)
│   ├── scanners/
│   │   ├── base.py          # Scanner ABC, ScanContext, StageResult, run_tool() (취소/타임아웃)
│   │   ├── parsers.py       # 도구 출력 → 정규화 (순수 함수, fixture 테스트)
│   │   ├── ports.py         # 프로파일별 포트 목록
│   │   └── naabu.py, nmap.py, httpx.py, tlsx.py, nuclei.py
│   ├── rules/               # 규칙 엔진(engine.py) + default.yaml
│   └── worker/
│       ├── celery_app.py    # 큐: scans / default
│       ├── tasks.py         # asm.scan.run, scheduler.tick, report.generate, maintenance.*, asm.aws.collect/prowler/verify
│       ├── pipeline.py      # 스코프 2차 검사 → 5단계 → 규칙 → 정리(diff, 위험 점수)
│       ├── persist.py       # upsert, 닫힌 포트, 위험 점수, 스냅샷 v2
│       ├── diff.py          # 직전 성공 스냅샷과 비교 → changes, 자동 해결 (D-034)
│       ├── scheduler.py     # 정기 스캔 tick (D-036)
│       ├── reaper.py        # 멈춘 스캔 정리 (D-032)
│       ├── progress.py      # Redis 진행률, 취소 플래그
│       └── dispatch.py      # API → Celery
├── migrations/              # Alembic
└── tests/
```

---

## 3. 인증과 인가

```
브라우저 ──(Authorization Code + PKCE)──▶ IdP (Keycloak /idp/ 또는 Cognito)
   │ access token (Bearer)
   ▼
/api/v1/* ─▶ get_current_principal ─▶ ① ADMIN_TOKEN 일치? → break-glass(admin)
                                      ② JWT 검증(JWKS, iss/aud/exp) → users upsert(issuer, sub) → Principal(role, team_ids)
          ─▶ require_role(viewer|operator|admin)  (엔드포인트마다 선언)
          ─▶ 핸들러: visibility.ip_clause / target_clause 로 팀 스코프 필터 (admin은 전체)
```

- **인증**: OIDC 액세스 토큰(D-049). ADMIN_TOKEN은 break-glass 전용(D-050).
- **인가**: 역할은 앱 DB. viewer < operator < admin (D-051). 팀 스코프(D-052).
- **공개 엔드포인트**: `/healthz`, `/readyz`, `/api/v1/auth/config`(로그인 화면용 issuer·client_id, 비밀값 없음).
- **회귀 방지**: `tests/test_auth.py`(모든 라우트가 토큰 없이 401), `tests/test_permissions.py`(역할 × 엔드포인트 매트릭스),
  `tests/test_team_scope.py`(팀 격리), `tests/test_oidc.py`(서명 위조, 다른 iss/aud, 만료, alg none/HS256 혼동, 키 롤오버).
- **프론트엔드**: `src/auth/provider.ts`(oidc-client-ts, break-glass), `useAuth().can(role)`로 버튼을 숨기거나 끈다(최종 판단은 서버).

---

## 4. 스캔 파이프라인

```mermaid
flowchart TD
    IN[POST /api/v1/scans<br/>target_id, profile] --> V1{API: 입력 검증<br/>+ 스코프 1차 검사}
    V1 -- 거부 --> E1[422 + 사유]
    V1 -- 통과 --> J[scan_jobs INSERT<br/>status=queued] --> Q[(Redis queue: scans)]
    Q --> V2{Worker: 스코프 2차 검사<br/>CIDR 확장 후 IP 단위}
    V2 -- 범위 밖 IP --> DROP[해당 IP 제외 + 감사 로그]
    V2 --> S1[① naabu<br/>TCP 포트 디스커버리]
    S1 --> S2[② nmap -sV<br/>열린 포트만]
    S2 --> S3[③ httpx<br/>웹 포트]
    S2 --> S4[④ tlsx<br/>TLS 포트]
    S3 --> S5[⑤ nuclei<br/>비파괴 템플릿]
    S4 --> S5
    S5 --> RE[⑥ 규칙 엔진]
    RE --> SC[⑦ 위험 점수]
    SC --> ST[⑧ upsert 저장<br/>first_seen / last_seen]
    ST --> DF[⑨ 이전 스캔과 diff<br/>changes]
```

### 4.1 단계 규칙
| 단계 | 도구 | 입력 | 비고 |
|---|---|---|---|
| 검증 | `ipaddress` | 사용자 입력 | 형식, 최대 대역(IPv4 /22, IPv6 /120), 사설/예약 대역 기본 거부, allowlist 포함, denylist 우선 |
| ① 포트 | naabu | IP 목록 | TCP connect, `-Pn`(ICMP 생략: AWS는 ICMP를 막는 경우가 많다). 포트는 프로파일 목록을 명시(D-016) |
| ② 서비스 | nmap `-sT -sV` | 열린 (ip, port) | 호스트별로 실행(최대 4개 병렬). 한 호스트 실패는 그 호스트만 기록 |
| ③ 웹 | httpx | 서비스명에 http가 있거나 흔한 웹 포트 | `-no-fallback`으로 http/https 둘 다 시도하고, https가 되는 포트의 http 결과는 버린다 |
| ④ TLS | tlsx | nmap tunnel=ssl, https 엔드포인트, 흔한 TLS 포트 | `-version-enum`으로 지원 버전 전체, 만료, 자체서명, SHA256 지문 |
| ⑤ 취약점 | nuclei | httpx URL + 그 외 열린 host:port | standard/deep만. `-etags intrusive,dos,fuzz`, `-ni`, `-omit-raw`. info는 panel/eol 태그만 보관(D-017) |
| ⑥ 규칙 | 내장 | 누적 결과 | `rules/*.yaml` (포트 노출, TLS, HTTP only 등) |

### 4.2 프로파일
| 프로파일 | 포트 범위 | nuclei | 용도 |
|---|---|---|---|
| quick | 큐레이션 ~100개 ∪ 규칙 감시 포트 | 실행 안 함 | 빠른 노출 확인 |
| standard | nmap 빈도 상위 1000 ∪ quick | 실행 | 기본값 |
| deep | 1-65535 | 실행 | 정기 심층 점검 |

### 4.3 확장성: Scanner 인터페이스
`app/scanners/base.py`
```python
class Scanner(ABC):
    name: ClassVar[str]
    def applies_to(self, ctx: ScanContext) -> bool: ...   # 프로파일과 이전 결과로 실행 여부 결정
    def run(self, ctx: ScanContext) -> StageResult: ...    # 도구 실행 → 정규화된 결과
```
- 파이프라인은 `[NaabuScanner, NmapScanner, HttpxScanner, TlsxScanner, NucleiScanner]` 목록을 순서대로 실행한다.
  각 단계 결과는 `ctx.results[stage]`에 누적되고, 다음 단계는 `ctx.all("open_ports")` 같은 식으로 앞 단계 결과를 읽는다.
- 도구를 바꾸려면(예: naabu 대신 masscan) 같은 `StageResult`를 돌려주는 구현체로 교체하면 된다.
- 한 단계가 실패해도 그 단계의 `errors`에 기록하고 다음 단계는 가능한 범위에서 계속한다.
  잡 상태는 `partial`이 된다.

### 4.4 명령 실행 안전 규칙
- 외부 도구는 **반드시** `run_tool(args: list[str], timeout_s=...)`로 실행한다 (`shell=False`, 타임아웃 필수).
- 대상 값은 `ipaddress.ip_address()`나 `ip_network()`로 파싱한 객체를 `str()`로 바꾼 것만 넘긴다.
  사용자 문자열을 그대로 넘기지 않는다.
- 대상 목록은 인자 대신 stdin이나 임시 파일(`-l`)로 넘긴다. 인자 길이 제한과 인자 주입을 함께 피할 수 있다.

### 4.5 진행률
워커는 단계가 바뀔 때마다 Redis `asm:scan:{id}:progress`에 다음을 기록한다:
`{status, current_stage, percent, stages: {scope|naabu|nmap|httpx|tlsx|nuclei|rules|persist: {status, 건수, error}}}`.
스캔이 끝나면 최종값을 `scan_jobs.progress`에 보존한다.
API는 `GET /api/v1/scans/{id}`와 WebSocket `/api/v1/ws/scans/{id}`로 이 값을 전달한다. WebSocket은 1초 간격으로 확인해서 바뀐 경우에만 보내고, 스캔이 끝나면 닫는다.
취소는 D-023의 협조적 취소로 처리한다.
워커가 죽어 멈춘 running 잡은 생존 키와 beat reaper가 `failed(worker_lost)`로 정리한다(D-032).

### 4.6 API 요약
| 메서드 | 경로 | 설명 |
|---|---|---|
| GET/POST | `/api/v1/scope` | 스코프 규칙 목록/추가 (allow/deny) |
| DELETE | `/api/v1/scope/{id}` | 삭제 |
| GET/POST | `/api/v1/targets` | 대상 목록(페이지)/등록. 검증 실패는 422 `{code, message}` |
| GET/DELETE | `/api/v1/targets/{id}` | 조회/삭제 (진행 중 스캔이 있으면 409) |
| PUT | `/api/v1/targets/{id}/schedule` | 정기 스캔 `{enabled, cron, profile}` (D-036). 오류: `cron_required`, `invalid_cron`, `schedule_too_frequent` |
| GET | `/api/v1/schedule/preview?cron=` | cron 검증 + 다음 실행 시각 |
| GET/POST | `/api/v1/scans` | 스캔 목록/요청 `{target_id, profile}` → 202 |
| GET | `/api/v1/scans/{id}` | 상태 + 실시간 진행률 |
| POST | `/api/v1/scans/{id}/cancel` | 취소 |
| WS | `/api/v1/ws/scans/{id}` | 진행률 스트림 (D-019 인증) |
| GET | `/api/v1/scans/{id}/report.html` | 요약 리포트 HTML (즉시 렌더링, CSP sandbox) |
| GET/POST | `/api/v1/scans/{id}/report` | PDF 상태(none/pending/ready/failed) / 다시 생성 (D-039) |
| GET | `/api/v1/scans/{id}/report.pdf` | PDF 다운로드 |
| GET | `/api/v1/hosts` | 필터: ip, cidr, min_risk, only_exposed, aws(true/false), aws_account_pk, aws_type / 정렬: risk, ip, last_seen. 항목마다 `aws`(연결된 리소스 요약) |
| GET | `/api/v1/hosts/{id}` | 서비스 → 웹/인증서, Finding, AWS 리소스, `aws_exposures`(SG × 스캔 판정) |
| GET | `/api/v1/findings` | 필터: severity[], status[], source[], host_id, ip, rule_id, q, resource_id, aws_account_pk / 정렬: sort=severity\|last_seen\|first_seen\|ip, order=asc\|desc. 호스트 없는 finding(Prowler)은 `ip: null` + `resource` |
| PATCH | `/api/v1/findings/{id}` | `{status: open|fixed|accepted, note}` |
| GET | `/api/v1/overview` | 자산 수, 열린 포트, 심각도별 open finding, 최근 변화 5건, 위험 Top 10 |
| GET | `/api/v1/changes` | 변화 목록. 필터: scan_job_id, target_id, change_type[], ip, severity[], include_baseline, since (D-034) |
| GET | `/api/v1/export/findings.csv` | findings 목록과 같은 필터로 CSV (D-038) |
| GET | `/api/v1/export/hosts.csv` | hosts 목록과 같은 필터로 CSV |
| GET/PUT/DELETE | `/api/v1/settings/scan` | 스캔 속도 기본값 조회/저장/초기화 + 읽기 전용 정책 (D-027) |
| GET/POST | `/api/v1/aws/accounts` | AWS 계정 목록/등록 `{account_id, name, role_arn, external_id, regions, auto_register, prowler_enabled}`. ExternalId는 응답에서 가림 (D-041) |
| GET/PATCH/DELETE | `/api/v1/aws/accounts/{id}` | 조회/수정/삭제 (삭제·자동 등록 끄기 시 자동 스코프 해제, D-044) |
| POST | `/api/v1/aws/accounts/{id}/verify` | worker가 AssumeRole → GetCallerIdentity (동기, 최대 45초) |
| POST | `/api/v1/aws/accounts/{id}/collect`, `/prowler` | 수집 / Prowler 실행 → 202. 진행 중이면 409 `aws_job_active`, Prowler 꺼짐 409 `prowler_disabled` |
| PUT | `/api/v1/aws/accounts/{id}/schedule` | 정기 수집 `{enabled, cron}` (Prowler가 켜진 계정은 Prowler도) |
| GET | `/api/v1/aws/jobs`, `/aws/jobs/{id}` | 작업 이력 (stats: 유형별 리소스 수, 신규/사라짐, 단위별 오류, 자동 등록 결과) |
| GET | `/api/v1/aws/resources` | 필터: account_pk, resource_type[], region, public, include_inactive, q |

검증 실패 코드: `invalid_format`, `host_bits_set`, `range_too_large`, `non_public_range`, `scope_not_allowed`, `scope_denied`, `scope_too_broad`.

### 4.7 프론트엔드 (Phase 2, 3)
```
frontend/
  openapi.json            # backend/scripts/export_openapi.py 출력 (커밋, 테스트로 최신 여부 검사)
  tools/openapi/          # openapi-typescript (TS5 격리, D-028)
  src/api/schema.d.ts     # 생성된 타입 — 직접 수정 금지 (npm run gen:api)
  src/api/client.ts       # openapi-fetch + 인증 미들웨어, ApiError {status, code, message, fields}
  src/api/hooks.ts        # useScanStream(WebSocket), useScanSettings, useScopeRules
  src/auth/               # AuthProvider 인터페이스 + TokenAuthProvider (OIDC 교체 지점, D-030)
  src/lib/severity.ts     # 심각도 색 단일 정의 (D-031)
  src/lib/target.ts       # 클라이언트 측 IP/CIDR 검증 (서버 규칙 미리보기)
  src/lib/changes.ts      # 변화 유형 라벨/설명
  src/lib/download.ts     # 인증 헤더로 파일 받기 (CSV, PDF, 리포트 HTML)
  src/components/ui.tsx   # 공통 UI: 로딩/빈 상태/오류(QueryView), 배지, 테이블, 모달
  src/components/aws.tsx  # AWS 리소스 배지, IP 구분, 태그
  src/pages/              # Login, Overview, Targets(+정기 스캔), Scans(+상세, 리포트), Assets(+상세, AWS 카드), Findings, Changes, AWS(계정·작업·리소스), Settings
  e2e/                    # Playwright: main-flow(스코프→대상→스캔→결과), phase3(리포트·diff·Changes·정기 스캔·CSV), phase4(AWS: moto), screenshots
```
화면 스크린샷은 [docs/screenshots/](screenshots/)에 있다.

### 4.8 검증용 랩
`deploy/lab/docker-compose.lab.yml`은 의도적으로 취약한 대상 3개(172.30.0.10~12)를 띄운다.
- 172.30.0.10: nginx. TLS 1.0~1.3 허용, 10일 뒤 만료되는 자체서명 인증서
- 172.30.0.11: HTTP만 제공
- 172.30.0.12: 인증 없는 Redis

이 랩으로 실제 도구를 써서 파이프라인 전체를 검증한다. 테스트 fixture도 이 랩에서 받은 실제 출력이다.

Phase 4: 랩 compose에 moto 서버(가짜 AWS API)가 있다. `scripts/lab_seed_aws.py`가 EIP 172.30.0.12(위 Redis) + SG(6379, 22 인터넷 개방)를 만들어,
수집 → 매핑 → 확인된 노출(6379)/잠재 노출(22) → Prowler까지 실제 AWS 없이 확인한다 (D-048).

---

## 5. 데이터 모델

```mermaid
erDiagram
    scope_rules {
        int id PK
        cidr cidr
        enum type "allow | deny"
        text description
        int owner_team_id "nullable (Phase 5)"
        timestamptz created_at
    }
    targets {
        int id PK
        text value "정규화된 IP/CIDR"
        text label
        text[] tags
        text owner "nullable (Phase 5)"
        text schedule_cron "nullable"
        bool schedule_enabled
        text schedule_profile
        timestamptz next_run_at "beat tick이 사용"
        timestamptz last_scheduled_at
        text last_schedule_error
        timestamptz created_at
    }
    scan_jobs {
        int id PK
        int target_id FK
        enum profile "quick|standard|deep"
        enum status "queued|running|succeeded|partial|failed|cancelled"
        jsonb progress
        text celery_task_id
        text requested_by "nullable"
        text error
        timestamptz created_at
        timestamptz started_at
        timestamptz finished_at
    }
    hosts {
        int id PK
        inet ip UK
        text reverse_dns
        int risk_score
        int aws_resource_id FK "nullable (Phase 4)"
        timestamptz first_seen
        timestamptz last_seen
    }
    services {
        int id PK
        int host_id FK
        int port
        text protocol
        text service
        text product
        text version
        enum state "open|closed"
        timestamptz first_seen
        timestamptz last_seen
    }
    web_endpoints {
        int id PK
        int service_id FK
        text url
        int status_code
        text title
        text server
        jsonb technologies
        text screenshot_path
        timestamptz first_seen
        timestamptz last_seen
    }
    certificates {
        int id PK
        int service_id FK
        text subject
        text[] sans
        text issuer
        timestamptz not_before
        timestamptz not_after
        text[] tls_versions
        text[] ciphers
        bool self_signed
        text fingerprint_sha256
        timestamptz first_seen
        timestamptz last_seen
    }
    findings {
        int id PK
        int host_id FK "nullable (D-046)"
        int resource_id FK "nullable, aws_resources"
        int service_id FK "nullable"
        enum source "rule|nuclei|tlsx|prowler|aws"
        text rule_id
        text title
        enum severity "critical|high|medium|low|info"
        jsonb evidence
        enum status "open|fixed|accepted"
        text status_note
        text fingerprint UK "host+port+source+rule_id 해시"
        timestamptz first_seen
        timestamptz last_seen
    }
    scan_snapshots {
        int id PK
        int scan_job_id FK
        jsonb summary "v2: ports_scanned, stages_ok, 포트/서비스/finding 집합"
        timestamptz created_at
    }
    scan_reports {
        int scan_job_id PK "FK"
        bytea pdf
        enum status "pending|ready|failed"
        text error
        timestamptz generated_at
    }
    changes {
        int id PK
        int scan_job_id FK
        enum change_type "new_host|new_port|closed_port|new_finding|resolved_finding|version_changed"
        text ref_table
        int ref_id
        jsonb detail
        timestamptz created_at
    }
    audit_logs {
        bigint id PK
        text actor
        text action "scan.create|scan.cancel|scope.create|scope.delete|finding.status ..."
        text object_type
        text object_id
        jsonb detail
        inet client_ip
        timestamptz created_at
    }

    targets ||--o{ scan_jobs : "scanned by"
    scan_jobs ||--|| scan_snapshots : produces
    scan_jobs ||--o| scan_reports : "PDF" 
    scan_jobs ||--o{ changes : records
    hosts ||--o{ services : exposes
    services ||--o{ web_endpoints : serves
    services ||--o{ certificates : presents
    hosts ||--o{ findings : has
    services ||--o{ findings : "has (optional)"
    aws_accounts ||--o{ aws_jobs : runs
    aws_accounts ||--o{ aws_resources : owns
    aws_resources ||--o{ aws_resource_ips : "public IPs"
    aws_resources ||--o{ findings : "has (prowler)"
    aws_resource_ips }o..o| hosts : "ip = ip"
```

**AWS 테이블 (Phase 4)**
- `aws_accounts`: account_id(UNIQUE), role_arn, external_id(응답에서 가림), regions[], auto_register, prowler_enabled, 정기 수집(cron, next_run_at), verified_at, last_collected_at
- `aws_jobs`: kind(collect\|prowler), status(queued\|running\|succeeded\|partial\|failed), trigger, stats(JSONB), error
- `aws_resources`: arn(UNIQUE), resource_type, region("global"), name, tags(JSONB), security_groups[], public, details(JSONB: SG 규칙, S3 공개 상태 등), active, first_seen/last_seen
- `aws_resource_ips`: (resource_id, ip) UNIQUE, ip(inet, index), kind(dedicated\|dynamic\|dns_record). hosts와는 IP 값으로 연결(FK 아님)
- `scope_rules.managed_by`, `targets.managed_by`: 자동 등록한 행 표시(`aws:<계정 id>`, D-044)

**설계 포인트**
- `hosts.ip`(UNIQUE), `services(host_id, port, protocol)`(UNIQUE), `findings.fingerprint`(UNIQUE)를 키로 **upsert**한다.
  스캔할 때마다 행을 새로 만들지 않고 `last_seen`을 갱신한다. 이번 스캔에서 보이지 않은 서비스는 `state=closed`가 된다.
- 스캔 시점의 상태 전체는 `scan_snapshots.summary`에 남긴다. `changes`는 직전 성공 스냅샷과 집합 차이(diff)로 만든다.
- 사용자와 소유 관련 컬럼(`owner`, `requested_by`, `owner_team_id`)은 지금은 nullable이다. Phase 5에서 FK로 바꾼다.
- PostgreSQL 네이티브 `inet`, `cidr` 타입을 쓴다. 대역 포함 검사(`<<=`)를 DB에서 할 수 있다.

---

## 6. 보안 요구사항 매핑

| # | 요구사항 | 구현 위치 | 상태 |
|---|---|---|---|
| 1 | 스코프 이중 검사 | `core/scope.py`: API(대상 등록, 스캔 요청 시) + Worker(IP 단위) | **완료** |
| 2 | 명령 주입 방지 | `scanners/base.py::run_tool` (리스트 인자, shell=False, 타임아웃) | **완료** (테스트 포함) |
| 3 | 인증 단일 dependency | `core/security.py::get_current_principal`(OIDC JWT 검증, break-glass), 라우터 레벨 강제 + 엔드포인트별 `require_role` | **완료** (권한 매트릭스 테스트) |
| + | 팀 스코프 격리 | `services/visibility.py`: 팀 allow 안·deny 밖만, 범위 밖 404 (D-052) | **완료** (테스트 포함) |
| 4 | 속도 제한 | naabu `-rate/-c`, httpx/nuclei `-rate-limit`, nuclei `-c`, 단계별 타임아웃 | **완료** |
| 5 | nuclei 파괴적 템플릿 제외 | `-exclude-tags`에 intrusive/dos/fuzz가 빠지면 실행 거부 | **완료** |
| 6 | 감사 로그 | 조회 화면·CSV(admin, D-053). user.created/update, team.*, auth.break_glass, export.audit, scope.create/delete, target.create/delete/schedule, scan.create(trigger)/cancel/schedule_skipped, finding.status, scan.targets_dropped, export.*, report.generate, notify.slack, aws.account.*, aws.collect/prowler, aws.job_reaped, 자동 등록 scope/target 생성·해제 | **완료** |
| 7 | 비밀값 관리 | `.env`(gitignore), `.env.example`, compose `${VAR:?}` | **완료** |
| + | 네트워크 노출 최소화 | frontend만 `127.0.0.1` 바인딩, DB와 Redis는 호스트에 노출 안 함 | **완료** |
| + | 컨테이너 권한 최소화 | 전부 non-root. worker는 `cap_drop: ALL` + `no-new-privileges` (connect 스캔, D-009) | **완료** |
| + | 웹 보안 헤더 | nginx: CSP, X-Frame-Options, nosniff, Referrer-Policy | **완료** |
| + | AWS 최소 권한 | 읽기 전용 역할 + ExternalId, 임시 자격 증명 미저장, API에는 AWS 자격 증명 없음, apigateway:GET 경로 제한, Prowler 프로세스에 앱 비밀값 미전달, 반납 EIP 자동 스코프 해제 (D-041, D-044, D-047) | **완료** (실제 AWS 미검증, moto로만 확인) |
| + | 내보내기/리포트/알림의 외부 문자열 | CSV 수식 주입 방지, 리포트 HTML 이스케이프 + CSP sandbox + sandbox iframe, Slack mrkdwn 이스케이프, 웹훅 URL은 hooks.slack.com만 (D-038~040) | **완료** |

---

## 7. Phase 로드맵

| Phase | 범위 | 완료 기준 |
|---|---|---|
| **0** ✅ | 뼈대: 디렉토리, compose, 인증 dependency, Scanner 인터페이스, 문서 | `docker compose up` → `/healthz` 200, `/api/v1/me` 토큰 검증, React 로그인 |
| **1** ✅ | 스캔 엔진과 API: 모델과 마이그레이션, scope/targets/scans/hosts/findings API, 5단계 스캐너와 파서, 규칙 엔진, 감사 로그, worker 이미지에 스캐너 설치(버전 고정과 SHA256 검증) | 테스트 대상 quick 스캔 결과 저장, 스코프 밖 요청 거부, 파서는 fixture로 테스트 |
| **2** ✅ | 대시보드: Overview, Targets, Scans(실시간 진행률), Assets, Findings, Settings. OpenAPI 타입 생성 | Playwright E2E: 스코프 → 대상 → 스캔 → 결과 |
| **3** ✅ | 변화 감지(diff), Changes 화면, 정기 스캔(beat), 위험 점수, CSV/PDF 내보내기, Slack 알림 | 두 번째 스캔에서 new_port, resolved가 기록됨 (E2E phase3) |
| **4** ✅ | AWS 연동: AssumeRole(읽기 전용)로 EC2/EIP/ELB/CloudFront/APIGW/RDS/S3/SG/Route53 수집, IP와 리소스 매핑, SG 노출과 실제 스캔 결과 상관 분석, Prowler 통합 | 공인 IP가 리소스 ARN과 태그로 표시됨 (E2E phase4, moto 랩) |
| **5** ✅ | 인증/인가 고도화: OIDC(Keycloak 옵션, Cognito 호환), RBAC(admin/operator/viewer), 팀별 스코프, 감사 로그 UI | 역할 × 엔드포인트 권한 매트릭스 테스트 통과, 실제 Keycloak SSO E2E (phase5) |
