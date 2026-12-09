# 설계 결정 기록 (Decision Log)

결정마다 **맥락, 결정, 이유, 되돌릴 조건**을 남긴다. 새 결정은 아래에 이어서 추가한다.

---

### D-001. 실행 위치: 스캐너 전용 EC2 (Ubuntu 24.04)
- **맥락**: 프롬프트에서 실행 위치가 비어 있었다(`{ }`).
- **결정**: 우리 AWS 계정 안 별도 VPC의 스캐너 전용 EC2(Ubuntu 24.04, 예: t3.medium)를 기본으로 한다.
- **이유**: 출발지 IP가 고정되어 대상 측 로그에서 식별할 수 있고 allowlist 예외도 처리하기 쉽다.
  Docker 지원이 안정적이다. Phase 4에서 Instance Profile로 AssumeRole하기 자연스럽다.
- **되돌릴 조건**: ECS/Fargate로 옮겨도 compose 서비스 구성은 그대로 대응된다.

### D-002. 최대 스캔 대역: IPv4 /22, IPv6 /120
- **결정**: `SCAN_MAX_IPV4_PREFIX=22`(1,024 IP), `SCAN_MAX_IPV6_PREFIX=120`(256 IP). 설정으로 바꿀 수 있다.
- **이유**: deep 프로파일(전 포트)에서 /22면 보수적 rate(300pps)로도 수 시간이 걸린다. 그보다 큰 대역은 나눠서 등록하게 한다.

### D-003. `/healthz`, `/readyz`는 인증 예외
- **맥락**: 요구사항은 "모든 엔드포인트는 get_current_principal을 거친다"이다.
- **결정**: `/api/v1/*`는 라우터 레벨에서 인증을 강제한다. 헬스체크 두 개만 예외다.
- **이유**: Docker와 LB 헬스체크는 토큰을 넣을 수 없다. 두 엔드포인트는 `ok`/`fail` 외의 정보를 노출하지 않는다.
  예외 범위는 `test_every_api_route_is_protected`로 고정했다.

### D-004. OpenAPI 문서는 dev에서만
- **결정**: `ASM_ENV=prod`이면 `/api/docs`와 `/api/openapi.json`을 비활성화한다.
- **이유**: 인증 없이 API 구조가 노출되는 것을 막는다. Phase 2의 프론트엔드 타입 생성은 dev 환경이나 CI에서 한다.

### D-005. 동기 SQLAlchemy + psycopg 3
- **결정**: async 엔진 대신 동기 세션을 쓴다. FastAPI는 sync 엔드포인트를 스레드풀에서 실행한다.
- **이유**: Celery 워커가 동기라서 같은 모델과 세션 코드를 공유할 수 있다.
  대시보드 트래픽은 적어서 async의 이점이 작다.
- **되돌릴 조건**: API 동시성이 병목이 되면 API만 `AsyncSession`으로 바꾼다.

### D-006. 대시보드는 기본적으로 127.0.0.1에만 바인딩
- **결정**: compose는 frontend만 호스트에 publish하고 `FRONTEND_BIND=127.0.0.1`이 기본이다. 접근은 SSH 터널이나 SSM 포트 포워딩으로 한다.
- **이유**: MVP 인증은 단일 토큰이다. 스캐너를 조작할 수 있는 UI를 인터넷에 노출하면 위험하다.
- **되돌릴 조건**: Phase 5(OIDC) 이후 ALB + ACM + SG 제한으로 노출한다.

### D-007. ADMIN_TOKEN 강도 검증
- **결정**: 32자 미만이거나 `.env.example` 플레이스홀더(`change-me...`)이면 앱 기동을 실패시킨다.
- **이유**: 기본값 그대로 배포하는 사고를 막는다.

### D-008. 프론트 토큰 보관: sessionStorage
- **결정**: 토큰을 sessionStorage와 React state에 둔다. 탭을 닫으면 사라진다.
- **이유**: localStorage보다 노출 기간이 짧다. 엄격한 CSP(`script-src 'self'`)로 XSS 위험을 줄인다.
  Phase 5에서 OIDC Authorization Code + PKCE로 바꾸고, 가능하면 BFF와 httpOnly 쿠키로 옮긴다.

### D-009. worker 컨테이너 권한 *(Phase 1에서 변경)*
- **결정**: naabu는 TCP connect 스캔(`-s c`), nmap은 `-sT`를 기본으로 쓴다. worker는 `cap_drop: [ALL]`과 `no-new-privileges`로 **추가 권한 없이** non-root(uid 10001)로 실행한다.
- **이유**: SYN 스캔에는 raw socket(NET_RAW)이 필요하다. 그런데 non-root 프로세스가 그 권한을 쓰려면 바이너리에 file capability(setcap)를 붙여야 한다.
  /22 이하 대역에서는 connect 스캔도 충분히 빠르다. 랩에서 IP 6개 × 포트 100여 개를 3초 안에 끝냈다.
- **SYN 스캔이 필요하면**: `NAABU_SCAN_TYPE=s`로 바꾸고, worker 이미지에서 `setcap cap_net_raw+ep /usr/local/bin/naabu`를 적용한 뒤 compose에 `cap_add: [NET_RAW]`를 추가한다.

### D-010. 스캐너 바이너리 설치 방식 *(D-013으로 대체)*
- 원래 계획은 GitHub 릴리스 zip + SHA256이었다. 결정이 바뀐 경위는 D-013에 있다.
- nuclei 템플릿은 이미지에 굽지 않고 볼륨(`nuclei-templates`)에 둔다. 워커가 기동할 때 `nuclei -update-templates`로 갱신한다(`NUCLEI_AUTO_UPDATE_TEMPLATES`).

### D-011. 의존성 고정
- **결정**: `requirements.in`(직접 의존성) → `requirements.txt`(pip freeze로 전체 고정). 프론트는 `package-lock.json`.
- **되돌릴 조건**: 팀이 uv나 pip-tools를 선호하면 `uv pip compile`로 바꾼다.

### D-012. 테스트 클라이언트: httpx2
- **맥락**: 현재 Starlette는 `httpx` 기반 TestClient에 지원 중단 경고를 내고 `httpx2`를 권장한다.
- **결정**: 개발 의존성은 `httpx2`를 쓴다. 런타임 의존성에는 HTTP 클라이언트를 넣지 않는다.

### D-013. ProjectDiscovery 도구는 Go 소스 빌드 (사용자 승인)
- **맥락**: 개발 세션의 네트워크 정책이 GitHub 릴리스 다운로드를 막았다. git 읽기와 Go 모듈 프록시는 허용되어 있었다.
- **결정**: Dockerfile `pdtools` 단계에서 `go install <module>@<고정 버전>`으로 빌드한다. Go 툴체인도 `GOTOOLCHAIN=go1.27.5`로 고정한다.
  고정 버전은 naabu v2.8.0, httpx v1.13.1, tlsx v1.5.2, nuclei v3.11.1이다.
- **무결성**: Go 모듈 다운로드는 `sum.golang.org` 투명성 로그로 해시가 검증되므로 변조되면 빌드가 실패한다.
  릴리스 바이너리 + SHA256과 같은 수준이고, 빌드 재현성은 오히려 높다(같은 소스, 같은 툴체인).
- **대가**: worker 이미지 빌드 시간이 몇 분 늘어난다. 실행 이미지에는 바이너리만 복사하므로 크기에는 영향이 없다.
- **업그레이드**: `backend/Dockerfile`의 `*_VERSION` ARG만 바꾸고, 파서 fixture 테스트를 새 버전 출력으로 다시 확인한다.

### D-014. worker 베이스 이미지: Ubuntu 24.04
- **결정**: api/beat는 `python:3.12-slim`, worker는 `ubuntu:24.04`(Python 3.12, nmap 7.94, libpcap)을 쓴다.
- **이유**: 실행 위치(D-001) EC2와 같은 배포판이다. 개발 세션에서 Debian 미러가 막혀 있었던 것도 이유다.
  Ubuntu 24.04의 기본 Python이 3.12라서 스택 요구사항도 그대로 지킨다.

### D-015. API 경로는 `/api/v1/*`
- **맥락**: Phase 1 프롬프트는 `/api/scope`, `/ws/scans/{id}`처럼 버전 없는 경로를 적었다.
- **결정**: Phase 0에서 정한 `/api/v1` 접두어를 유지한다. 실제 경로는 `/api/v1/scope`와 `/api/v1/ws/scans/{id}`다.
- **이유**: 인증 dependency가 라우터 단위(`/api/v1`)로 걸려 있다. 버전 접두어가 있으면 Phase 5에서 API가 깨지지 않게 바꾸기도 쉽다.
  WebSocket도 `/api` 아래에 두면 nginx 프록시 규칙 하나로 처리된다.

### D-016. 프로파일별 포트 목록은 직접 관리
- **결정**: naabu의 `-top-ports` 대신 명시적인 포트 목록을 넘긴다.
  quick은 큐레이션 목록(~100개) ∪ 규칙 감시 포트, standard는 nmap-services 빈도 상위 1000 ∪ quick, deep은 전체다.
- **이유**:
  1. naabu top-100에는 6379, 27017, 9200, 2375, 10250 같은 **Critical 규칙 포트가 빠져 있다**.
  2. 확인한 포트 범위를 정확히 알아야 "이번 스캔에서 닫힌 포트"를 판정할 수 있다. quick으로 확인하지 않은 포트를 closed로 바꾸면 안 된다.
- 규칙 파일에 `open_port` 규칙을 추가하면 그 포트는 자동으로 모든 프로파일에 들어간다.

### D-017. nuclei 실행 정책
- **결정**: 한 번에 `-severity info,low,medium,high,critical`로 실행한다. 결과 중 info는 `NUCLEI_KEEP_INFO_TAGS`(기본 `panel,eol`) 태그가 붙은 것만 보관한다.
  `-exclude-tags`에 intrusive, dos, fuzz가 빠지면 코드가 실행을 거부한다. `-no-interactsh`(외부 OAST 서버 사용 안 함)와 `-omit-raw`(요청/응답 원문 미보관)를 쓴다.
- **근거(랩 측정)**: 대상 4개 기준으로 info 포함 5분 52초, low 이상만 4분 44초였다. 추가 비용이 25%라서 두 번 나눠 돌리는 것보다 낫다.
  info 53건 중 대부분은 tech-detect, missing-headers 같은 노이즈였다.
- 관리자 패널(nuclei `panel` 태그, info)은 규칙 엔진의 `admin-panel-exposed`가 High로 올린다.
- **소요 시간(랩 실측)**: 기본값 `NUCLEI_RATE_LIMIT=50`으로 입력 4개(URL 3 + host:port 1)에 약 19분이 걸렸다.
  nuclei 시간은 입력 수에 거의 비례하므로, /22 전체를 standard로 돌리는 것은 정기(야간) 스캔용이다. 빠른 확인은 quick(랩 20초)을 쓴다.
- nuclei 결과는 실행마다 조금씩 다를 수 있다. 랩에서 `self-signed-ssl`이 한 번은 나오고 한 번은 안 나왔다.
  그래서 핵심 판정(자체서명, 만료, TLS 버전, 포트 노출)은 결정적인 자체 규칙이 맡고, nuclei는 보강용으로 쓴다.

### D-018. 스코프와 대상 입력 규칙
- allow 규칙은 IPv4 /8, IPv6 /16보다 넓을 수 없다(`0.0.0.0/0` allow 같은 실수 방지). deny는 제한하지 않는다.
- 호스트 비트가 켜진 CIDR(`1.2.3.4/24`)은 자동으로 고치지 않고 거부한다(의도가 모호함). 단일 IP는 `/32`, `/128`로 정규화한다.
- 비공인 대역은 `ipaddress.is_private` 대신 **IANA special-purpose 목록을 명시**해서 판정한다(Python 버전마다 판정이 다름).
  대상이 그 대역과 **겹치기만 해도** 거부한다. IPv4-mapped IPv6(`::ffff:10.0.0.1`) 같은 우회 표기도 막는다.
- 대상은 allow 규칙들의 **합집합**에 완전히 포함되어야 한다(인접한 /24 두 개로 /23 허용 가능). deny와 일부라도 겹치면 대상 전체를 거부한다.
- Worker는 스캔 시점에 **IP 단위로** 다시 판정한다. 대상 등록 뒤에 추가된 deny 규칙에 걸린 IP는 빼고 스캔하며, 그 사실을 감사 로그(`scan.targets_dropped`)에 남긴다.

### D-019. WebSocket 인증
- 브라우저 WebSocket API는 헤더를 설정할 수 없다. 그래서 (1) `Authorization` 헤더(비브라우저 클라이언트) 또는 (2) 연결 직후 첫 메시지 `{"token": "..."}`로 인증한다.
  URL 쿼리스트링 토큰은 프록시와 접근 로그에 남으므로 지원하지 않는다.
- HTTP와 WS 모두 `authenticate_token()` 하나로 검증한다(Phase 5에서 함께 교체).

### D-020. nmap은 XML 출력
- nmap에는 JSON 출력 모드가 없어서 `-oX -`(stdout XML)를 파싱한다. 나머지 네 도구는 JSON Lines다.

### D-021. Finding 생명주기
- fingerprint는 `sha256(ip|port|source|rule_id|위치)`다. 같은 문제는 스캔이 반복돼도 한 행으로 upsert된다(`last_seen` 갱신).
- 사용자가 `fixed`로 바꿨는데 다시 발견되면 자동으로 `open`으로 재오픈한다(회귀). `accepted`(위험 수용)는 유지한다.
- 스캔에서 더 이상 보이지 않는 finding을 자동으로 닫는 처리는 Phase 3의 diff에서 한다.

### D-022. 위험 점수 (MVP)
- 호스트 점수 = Σ(open finding 가중치)이고 상한은 100이다. 가중치는 critical 40, high 20, medium 8, low 3, info 0이다.
  Finding 상태를 바꾸면 즉시 다시 계산한다. Phase 3에서 노출 포트 가중치를 추가해 고도화한다.

### D-023. 대상당 동시 스캔 1개, 협조적 취소
- 같은 대상에 queued/running 스캔이 있으면 새 스캔 요청은 409다(대상 행 잠금으로 경쟁 상태 방지).
- 취소: queued는 즉시 `cancelled`로 바꾸고 Celery revoke한다. running은 Redis 취소 플래그를 세우면 워커가 1초 안에 감지하고
  실행 중인 도구 프로세스를 kill한 뒤 `cancelled`로 끝낸다. 그때까지 수집한 결과는 보존한다.
  Celery `terminate=True`는 하위 프로세스(nmap 등)를 남기므로 쓰지 않는다.

### D-024. 외부 도구 실행 시 stdin은 항상 닫는다
- ProjectDiscovery 도구는 stdin이 TTY가 아니면 stdin에서 대상을 읽으려고 대기한다. 개발 중 naabu가 무한 대기했다.
  `run_tool`은 입력이 없으면 stdin을 `/dev/null`로 연결한다. 이 동작은 회귀 테스트로 고정했다.

### D-025. nuclei 결과의 고유 키에 matcher 포함
- 한 템플릿이 매처별로 여러 결과를 낸다. 예를 들어 `weak-cipher-suites`는 `tls-1.0`과 `tls-1.1`을 따로 낸다.
  고유 키가 `위치`만이면 두 결과가 한 행으로 합쳐져 앞의 증거를 덮어쓴다(실제 스캔에서 발견).
  그래서 고유 키는 `matched-at|matcher-name`으로 하고, 제목에 `(matcher)`를 붙인다.

---

## Phase 2 (대시보드)

### D-026. 변화(changes)는 Phase 2에서 저장 시점에 기록
- Overview의 "최근 변화"를 채우려면 변화 데이터가 필요하다. 별도 diff 단계(Phase 3 계획)를 기다리지 않고, `Persister`가 upsert할 때 함께 기록한다.
  - `new_host`: hosts INSERT (`RETURNING xmax = 0`)
  - `new_port`: 처음 보는 포트, 또는 closed였다가 다시 열린 포트 (`reopened`)
  - `closed_port`: `close_missing_services`
  - `new_finding`: 새 fingerprint, 또는 `fixed`였다가 재발 (`regression`)
  - `version_changed`: 서비스 제품이나 버전 변경
- 같은 결과로 다시 스캔하면 변화가 기록되지 않는다(테스트로 고정).
- `resolved_finding`(스캔에서 사라진 finding)은 "그 finding이 검사 범위 안이었나"를 판단해야 하므로 Phase 3로 남긴다.

### D-027. 스캔 속도 기본값은 DB(app_settings)에 저장하고, 코드 상한으로 제한
- Settings 화면에서 바꿀 수 있어야 해서 `.env`만으로는 부족하다. `app_settings` 테이블(key, JSONB)에 저장된 값이 있으면 그것을, 없으면 `.env` 값을 쓴다.
- 어느 경로든 `HARD_LIMITS`(naabu rate ≤ 1000, concurrency ≤ 100, nuclei rate ≤ 150, concurrency ≤ 50)를 넘을 수 없다.
  `.env`에 더 큰 값이 있어도 잘라서 쓴다. 상한을 올리려면 코드 리뷰를 거치게 한다.
- 워커는 스캔 시작 시점에 한 번 읽는다. 실행 중인 스캔에는 영향이 없다. 변경과 초기화는 감사 로그에 남긴다.
- 스코프 크기 제한, 사설 대역 허용, nuclei 제외 태그 같은 **안전 정책**은 계속 `.env` 전용이다(UI에서는 읽기 전용).

### D-028. 프론트엔드 API 타입: openapi.json 커밋 + openapi-typescript + openapi-fetch
- `backend/scripts/export_openapi.py`가 앱에서 스키마를 뽑아 `frontend/openapi.json`에 저장한다. `openapi-typescript`가 이것으로 `src/api/schema.d.ts`를 만든다(`npm run gen:api`).
- 런타임 클라이언트는 `openapi-fetch`(약 6kB)다. 경로, 파라미터, 응답 타입이 스키마에서 정해진다.
- 백엔드 테스트 `test_openapi_export.py`는 커밋된 openapi.json이 현재 API와 같은지 검사한다. API를 바꾸고 타입 재생성을 잊으면 CI에서 실패한다.
- WebSocket 메시지(`ScanProgressMessage`)는 OpenAPI에 나오지 않는다. 그래서 components에 직접 추가해 같은 방식으로 타입을 만든다.
- `openapi-typescript`는 TypeScript 5 컴파일러 API가 필요하고, 앱은 TS 7을 쓴다. 그래서 `frontend/tools/openapi/`에 별도 package.json으로 격리했다. 앱 빌드와 Docker 이미지에는 들어가지 않는다.

### D-029. 라우터는 직접 구현 (의존성 추가 안 함)
- 화면 7개와 상세 2개에는 History API 위의 약 60줄 라우터(`src/router.tsx`)로 충분하다. 필터 상태는 URL 쿼리에 둬서 새로고침하거나 공유해도 유지된다.
- 중첩 라우트, 로더, 코드 분할 라우트가 필요해지면 react-router로 바꾼다.

### D-030. 인증 모듈 분리 (OIDC 교체 지점)
- `src/auth/provider.ts`의 `AuthProvider` 인터페이스는 `authorizationHeader`, `websocketHello`, `login`, `logout`, `subscribe`를 정의한다.
  현재 구현은 `TokenAuthProvider` 하나다. 토큰은 메모리와 sessionStorage에 두며, 탭을 닫으면 사라진다.
- API 클라이언트 미들웨어와 WebSocket 훅은 이 인터페이스만 사용한다. OIDC로 바꿀 때는 `OidcAuthProvider`를 추가하고 `authProvider` 한 줄만 바꾼다.
- 401 응답을 받으면 자동으로 로그아웃하고 로그인 화면으로 보낸다.

### D-031. 심각도 색상
- 색은 `src/lib/severity.ts` 한 곳에서만 정의한다. 배지, 차트, 필터 칩이 모두 여기서 가져간다.

  | 심각도 | 색 |
  |---|---|
  | Critical | `#db2777` |
  | High | `#f0602a` |
  | Medium | `#a16207` |
  | Low | `#0d9488` |
  | Info | `#7c6fc4` |

- 다크 표면(#0f172a) 기준으로 팔레트 검증기를 돌려 명도 대역, 채도, 대비, 인접 색 구분을 통과시켰다.
- 빨강과 주황 계열은 일반 시각에서도 구분이 부족했다(ΔE < 15). 그래서 Critical은 크림슨/핑크 계열로 옮겼다.
- 색각 이상 기준 인접 구분은 경계값(ΔE 6.3)이다. 그래서 심각도는 **항상 텍스트 라벨과 함께** 표시하고, 색만으로 구분하지 않는다.

### D-032. 멈춘 스캔 정리 (heartbeat + reaper), Phase 3에서 앞당김
- 워커 컨테이너가 재시작되면 running 잡이 영원히 남는다. 재전달된 태스크는 status가 queued가 아니어서 건너뛴다.
  E2E 중 실제로 발생했다: 그 대상에 새 스캔을 걸 수도, 대상을 삭제할 수도 없었다.
- 실행 중 잡은 `CancelCheck`(약 1초마다 호출)가 15초마다 `asm:scan:{id}:alive`(TTL 90초)를 갱신한다.
- beat가 1분마다 `asm.maintenance.reap_stale_scans`를 실행한다. 시작 후 2분이 지났고 생존 키가 없는 running 잡을 `failed`(`worker_lost`)로 바꾸고 감사 로그를 남긴다.

### D-033. E2E는 실제 스택과 실제 스캐너로
- Playwright E2E는 mock 없이 docker compose 스택과 랩 네트워크를 대상으로 돈다. 실제 naabu, nmap, httpx, tlsx가 quick 스캔을 수행한다.
- 테스트는 시작할 때 API로 랩 스코프와 대상을 지우므로 반복 실행할 수 있다.
- `@playwright/test`는 샌드박스와 CI 이미지의 브라우저 버전에 맞춰 정확한 버전(1.63.0)으로 고정했다.
- 스크린샷 프로젝트는 E2E 다음에 돌아 `docs/screenshots/`를 갱신한다.
