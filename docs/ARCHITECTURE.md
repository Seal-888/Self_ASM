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
```

| 서비스 | 역할 | 노출 |
|---|---|---|
| frontend | React SPA 제공, `/api`를 api로 리버스 프록시, 보안 헤더 | 호스트 `127.0.0.1:8080`만 |
| api | 입력 검증, 스코프 검사(1차), 잡 생성, 결과 조회, 인증 | 내부 |
| worker | 스캔 파이프라인 실행, 스코프 재검사(2차), 결과 정규화와 저장 | 내부 (외부로 나가는 스캔 트래픽만) |
| beat | 정기 스캔 스케줄링 (Phase 3) | 내부 |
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
│   │   └── scope.py         # (Phase 1) 입력 검증 + allow/deny 판정
│   ├── api/
│   │   ├── router.py        # /api/v1 라우터: 라우터 레벨 Depends(get_current_principal)
│   │   └── routes/          # health(공개), me, (Phase 1) scope, targets, scans, hosts, findings
│   ├── db/                  # Base(naming convention), 세션
│   ├── models/              # (Phase 1) SQLAlchemy 모델
│   ├── scanners/
│   │   ├── base.py          # Scanner ABC, ScanContext, StageResult, run_tool()
│   │   └── naabu.py, nmap.py, httpx.py, tlsx.py, nuclei.py   # (Phase 1)
│   ├── rules/               # (Phase 1) 자체 규칙 엔진 + rules/*.yaml
│   └── worker/
│       ├── celery_app.py    # 큐: scans / default
│       └── tasks.py         # (Phase 1) asm.scan.run 파이프라인 태스크
├── migrations/              # Alembic
└── tests/
```

---

## 3. 인증과 인가

```
요청 ─▶ /api/v1/* 라우터 ─▶ Depends(get_current_principal) ─▶ Principal ─▶ (선택) require_roles(...)
```

- **MVP**: `Authorization: Bearer <ADMIN_TOKEN>`. `secrets.compare_digest`로 비교한다.
  토큰은 최소 32자이고, `.env.example`의 플레이스홀더 값이면 기동하지 않는다.
- **공개 엔드포인트**: `/healthz`(liveness), `/readyz`(DB, Redis 확인)뿐이다. 둘 다 데이터를 노출하지 않는다.
- **회귀 방지**: `tests/test_auth.py::test_every_api_route_is_protected`가 `/api/v1` 아래 모든 라우트에
  토큰 없이 요청해서 401이 나오는지 검사한다.
- **Phase 5 교체 지점**: `get_current_principal` 내부만 OIDC JWT 검증으로 바꾼다.
  `Principal(subject, roles, teams)` 형태는 유지하므로 라우터는 바꿀 필요가 없다.
  프론트엔드는 `src/api/client.ts`의 `auth` 모듈만 교체한다.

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
| ① 포트 | naabu | IP 목록 | ICMP 생략(`-Pn`과 같은 효과). AWS는 ICMP를 막는 경우가 많기 때문. rate와 concurrency는 설정값 |
| ② 서비스 | nmap `-sV` | 열린 (ip, port) | 열린 포트만 지정하므로 빠르다. `-oX`로 받아 파싱 |
| ③ 웹 | httpx | 서비스가 http(s)이거나 웹 포트 | status, title, server, tech, 리다이렉트 |
| ④ TLS | tlsx | TLS 서비스 | 만료, 자체서명, TLS1.0/1.1, 약한 cipher |
| ⑤ 취약점 | nuclei | httpx URL + 네트워크 서비스 | `-etags intrusive,dos,fuzz`, `-severity low,medium,high,critical`, rate-limit |
| ⑥ 규칙 | 내장 | 누적 결과 | `rules/*.yaml` (포트 노출, TLS, HTTP only 등) |

### 4.2 프로파일
| 프로파일 | 포트 범위 | nuclei | 용도 |
|---|---|---|---|
| quick | top 100 | 실행 안 함 | 빠른 노출 확인 |
| standard | top 1000 | 실행 | 기본값 |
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
워커는 단계가 바뀔 때마다 Redis `scan:{id}:progress`에 `{stage, done, total, pct}`를 기록한다.
API는 `GET /api/v1/scans/{id}`와 WebSocket `/api/v1/ws/scans/{id}`로 이 값을 전달한다.
취소는 `revoke(terminate=True)`와 DB 상태 `cancelled`로 처리한다.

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
        text schedule_cron "nullable (Phase 3)"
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
        int host_id FK
        int service_id FK "nullable"
        enum source "rule|nuclei|tlsx|prowler"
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
        jsonb summary "호스트/포트/finding 집합"
        timestamptz created_at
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
    scan_jobs ||--o{ changes : records
    hosts ||--o{ services : exposes
    services ||--o{ web_endpoints : serves
    services ||--o{ certificates : presents
    hosts ||--o{ findings : has
    services ||--o{ findings : "has (optional)"
```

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
| 1 | 스코프 이중 검사 | `core/scope.py`를 API와 Worker에서 각각 호출 | Phase 1 |
| 2 | 명령 주입 방지 | `scanners/base.py::run_tool` (리스트 인자, shell=False, 타임아웃) | **완료** (테스트 포함) |
| 3 | 인증 단일 dependency | `core/security.py::get_current_principal`, 라우터 레벨 강제 | **완료** (테스트 포함) |
| 4 | 속도 제한 | `Settings.naabu_*`, `nuclei_*` (보수적 기본값) | 설정 **완료**, 적용은 Phase 1 |
| 5 | nuclei 파괴적 템플릿 제외 | `Settings.nuclei_exclude_tags` → `-etags` | 설정 **완료**, 적용은 Phase 1 |
| 6 | 감사 로그 | `audit_logs` + 서비스 계층 헬퍼 | Phase 1 |
| 7 | 비밀값 관리 | `.env`(gitignore), `.env.example`, compose `${VAR:?}` | **완료** |
| + | 네트워크 노출 최소화 | frontend만 `127.0.0.1` 바인딩, DB와 Redis는 호스트에 노출 안 함 | **완료** |
| + | 컨테이너 권한 최소화 | api/frontend는 non-root, worker는 `cap_drop: ALL` 후 `NET_RAW`/`NET_ADMIN`만 추가 | **완료** |
| + | 웹 보안 헤더 | nginx: CSP, X-Frame-Options, nosniff, Referrer-Policy | **완료** |

---

## 7. Phase 로드맵

| Phase | 범위 | 완료 기준 |
|---|---|---|
| **0 (현재)** | 뼈대: 디렉토리, compose, 인증 dependency, Scanner 인터페이스, 문서 | `docker compose up` → `/healthz` 200, `/api/v1/me` 토큰 검증, React 로그인 |
| **1** | 스캔 엔진과 API: 모델과 마이그레이션, scope/targets/scans/hosts/findings API, 5단계 스캐너와 파서, 규칙 엔진, 감사 로그, worker 이미지에 스캐너 설치(버전 고정과 SHA256 검증) | 테스트 대상 quick 스캔 결과 저장, 스코프 밖 요청 거부, 파서는 fixture로 테스트 |
| **2** | 대시보드: Overview, Targets, Scans(실시간 진행률), Assets, Findings, Settings. OpenAPI 타입 생성 | Playwright E2E: 스코프 → 대상 → 스캔 → 결과 |
| **3** | 변화 감지(diff), Changes 화면, 정기 스캔(beat), 위험 점수, CSV/PDF 내보내기, Slack 알림 | 두 번째 스캔에서 new_port, resolved가 기록됨 |
| **4** | AWS 연동: AssumeRole(읽기 전용)로 EC2/EIP/ELB/CloudFront/APIGW/RDS/S3/SG/Route53 수집, IP와 리소스 매핑, SG 노출과 실제 스캔 결과 상관 분석, Prowler 통합 | 공인 IP가 리소스 ARN과 태그로 표시됨 |
| **5** | 인증/인가 고도화: OIDC(Cognito 또는 Keycloak), RBAC(admin/operator/viewer), 팀별 스코프, 감사 로그 UI | 역할 × 엔드포인트 권한 매트릭스 테스트 통과 |
