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
- **Phase 3에서 D-034로 대체됨.** 저장 시점 기록은 제거했다.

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

## Phase 3 (변화 추적, 정기 스캔, 위험 점수, 내보내기, 알림)

### D-034. 변화는 스캔 종료 시 "직전 성공 스캔 스냅샷"과 diff해서 기록 (D-026 대체)
- 저장 시점 기록(D-026)은 "검사하지 않은 것"과 "사라진 것"을 구분하지 못한다. 예: deep 스캔 뒤에 quick 스캔을 돌리면 quick이 보지 않은 포트가 닫힌 것처럼 보인다.
- 그래서 파이프라인의 persist 단계가 이번 스캔의 **스냅샷 v2**(`scan_snapshots` 테이블)를 만들고, 같은 대상의 직전 `succeeded`/`partial` 스캔 스냅샷과 비교한다(`app/worker/diff.py`).
  - 스냅샷 내용: 프로파일, `ports_scanned`(`all` 또는 포트 목록), `stages_ok`, `stage_errors`, 노출 호스트, 열린 포트, 서비스(제품/버전), finding(fingerprint → id·심각도·소스).
  - `cancelled`/`failed` 스캔은 기준이 되지 않는다.
- 기록 규칙:

  | 유형 | 조건 |
  |---|---|
  | `new_host` | 직전 스냅샷에서 열린 포트가 없던 호스트에 열린 포트가 생김 ("새 노출 호스트") |
  | `new_port` | 직전에 없던 `ip:port` |
  | `closed_port` | 직전에 열려 있었고, **이번 스캔이 그 포트를 검사했고**(`ports_scanned`), naabu 단계가 성공했는데 안 보임 |
  | `version_changed` | 양쪽 모두 버전 정보가 있고 제품/버전 문자열이 다름 |
  | `new_finding` | 직전에 없던 fingerprint |
  | `resolved_finding` | 직전에 있던 finding이 사라졌고, (a) 그 포트가 `closed_port`이거나(`reason=port_closed`) (b) 그 finding을 만든 단계(nuclei/tlsx/rules)가 이번에 정상 실행됨(`reason=not_detected`). rule finding은 단계 오류가 하나라도 있으면 해결로 보지 않는다(입력이 불완전할 수 있음). |

- 첫 스캔이거나 직전 스냅샷이 옛 형식이면 현재 상태 전체를 `detail.baseline = true`로 기록한다. 화면에서는 "기준선"으로 표시하고 숨길 수 있다.
- `resolved_finding`이 된 `open` finding은 자동으로 `fixed`가 되고 메모 "자동 해결: 스캔 #N에서 더 이상 발견되지 않음"이 붙는다. 다시 발견되면 기존 규칙대로 `open`으로 재오픈된다. `accepted`는 사용자의 결정이라 건드리지 않는다(변화 기록만 남는다).
- 같은 결과로 재스캔하면 변화 0건(테스트 및 실제 스택에서 확인).

### D-035. 호스트 위험 점수 산식
`app/core/risk.py`. finding 상태 변경, 스캔 종료 때 재계산한다.

```
raw   = Σ (open finding 심각도 가중치) + min(30, Σ 열린 포트 노출 가중치)
score = max( 바닥값(open finding 중 최고 심각도), round(100 × (1 − e^(−raw / 40))) )   → 0~100 정수
```

| 심각도 | 가중치 | 바닥값 |
|---|---|---|
| Critical | 40 | 70 |
| High | 20 | 50 |
| Medium | 8 | 25 |
| Low | 3 | 5 |
| Info | 0 | 0 |

| 열린 포트 | 노출 가중치 |
|---|---|
| 민감 포트 (DB·캐시·원격관리·파일공유: 21, 23, 135, 139, 445, 1433, 1521, 2049, 2375/2376, 2379, 3306, 3389, 4369, 5432, 5601, 5900, 5984, 6379, 8086, 9042, 9200/9300, 11211, 15672, 27017/27018, 50070) | 10 |
| 웹 포트 (80, 443, 8080, 8443) | 1 |
| 그 밖의 포트 | 3 |

- `open` finding만 센다. `fixed`, `accepted`는 점수에서 빠진다(위험 수용하면 점수가 내려간다).
- **지수 정규화**를 쓴 이유: 단순 합을 100에서 자르면 위험한 호스트끼리 모두 100이 되어 순위가 사라진다. `1 − e^(−raw/40)`은 100에 점근하므로 큰 값끼리도 순서가 유지된다. raw 40(Critical 하나)이면 63, raw 80이면 86.
- **바닥값**을 둔 이유: Low가 많이 쌓인 호스트가 Critical 하나 있는 호스트보다 높아지는 역전을 막는다. Critical이 하나라도 있으면 최소 70, High면 50.
- 노출 가중치 상한(30)을 둔 이유: 포트가 많을 뿐인 웹 서버가 실제 취약점이 있는 호스트보다 위로 올라가지 않게 한다.
- 예시 (테스트 `test_risk.py`로 고정):

  | 상황 | raw | 점수 |
  |---|---|---|
  | 웹만 열림 (443) | 1 | 2 |
  | 80, 443 | 2 | 5 |
  | Low 1 + 8080 | 3+1 | 10 |
  | Redis 노출 (6379), finding 없음 | 10 | 22 |
  | Medium + Low + Low, 80/443 | 14+2 | 33 |
  | High 1 + 22 | 20+3 | 44 → 바닥값 **50** |
  | Critical 1 + 6379 | 40+10 | **71** |
  | Low 6개, 포트 없음 | 18 | 36 |
  | Critical 2 + High 2 + 3306, 6379, 22 | 120+23 | 97 |

- 알려진 한계: Low 6개(36)가 Medium 1개(25)보다 높다. 의도된 동작(작은 문제가 많이 쌓인 것도 위험)으로 본다. Critical/High 역전만 바닥값으로 막는다.
- 산식이 바뀌면 기존 점수가 맞지 않으므로, 워커가 시작할 때 `asm.maintenance.rescore_hosts`로 모든 호스트를 한 번 재계산한다(멱등).
- 포트가 모두 닫힌 호스트는 이번 스캔 결과에 없지만 점수 재계산 대상에 포함한다(포트 닫힘·자동 해결된 호스트). 실제 스택 검증 중 발견해 고쳤다.

### D-036. 정기 스캔: beat의 1분 tick + 대상별 `next_run_at`
- Celery beat의 `beat_schedule`은 프로세스 시작 시 고정된다. 대상별 cron을 UI에서 켜고 끄려면 beat를 재시작하거나 DB 스케줄러(django-celery-beat, RedBeat 등) 의존성을 추가해야 한다.
- 대신 beat는 `asm.scheduler.tick` 하나만 1분마다 보낸다. tick은 `schedule_enabled AND next_run_at <= now`인 대상을 `FOR UPDATE SKIP LOCKED`로 잡아 `next_run_at`을 다음 시각으로 옮기고 스캔을 만든다. 워커가 여러 개여도 중복 실행되지 않는다.
- cron 파싱은 Celery에 포함된 `crontab_parser`를 쓴다(새 의존성 없음). 표준 5필드, 요일 0=일요일(7은 거부), 일·요일이 모두 지정되면 OR(표준 cron과 같음).
- cron은 `SCHEDULE_TIMEZONE`(기본 UTC, `.env.example`은 Asia/Seoul) 기준으로 해석한다.
- **1시간보다 잦은 식은 거부**한다(`schedule_too_frequent`). 보수적 스캔 원칙과 같은 이유이며, 다음 실행 몇 개의 최소 간격으로 검사한다.
- 놓친 실행(beat 정지 등)은 따라잡지 않고 다음 시각부터 실행한다. 한꺼번에 몰아 스캔하지 않기 위해서다.
- 스캔 요청은 수동 요청과 같은 코드(D-037)를 거친다. 스코프 밖이 됐거나 진행 중 스캔이 있으면 건너뛰고 `last_schedule_error`와 감사 로그(`scan.schedule_skipped`)를 남긴다. 요청자는 `system:scheduler`.
- UI에서 켤 때 서버가 cron을 검증하고 스코프를 미리 확인한다. `GET /schedule/preview`로 다음 실행 시각을 보여준다.

### D-037. 스캔 요청 로직을 서비스로 분리
- 수동(API)과 정기(scheduler) 스캔이 같은 검사를 거쳐야 한다: 스코프 재확인, 대상 행 잠금, 진행 중 스캔 409, 감사 로그, 큐 등록 실패 시 503.
- `app/services/scan_requests.py`의 `start_scan()`으로 옮기고 API와 scheduler가 함께 쓴다. 감사 로그에 `trigger: manual | schedule`을 남긴다.

### D-038. CSV 내보내기
- `GET /export/findings.csv`, `GET /export/hosts.csv`. 목록 화면과 **같은 필터 파라미터**를 받는다(필터 의존성을 공유). 화면의 "CSV 내보내기"는 현재 필터를 그대로 넘긴다.
- **CSV injection 방지**: 값이 `= + - @ \t \r`로 시작하면 앞에 `'`를 붙인다. finding 제목, HTTP 제목, 배너처럼 스캔 대상 서버가 정할 수 있는 값이 들어가기 때문이다.
- Excel에서 한글이 깨지지 않게 UTF-8 BOM을 붙인다. 최대 100,000행. 내보내기는 감사 로그(`export.findings`, `export.hosts`, 행 수)에 남긴다.
- 브라우저는 `fetch`에 Authorization 헤더를 붙여 Blob으로 받는다. 토큰을 URL 쿼리에 넣지 않는다.

### D-039. 스캔 요약 리포트: HTML → PDF는 worker 이미지의 WeasyPrint로 (사용자 승인)
- 선택지: (a) WeasyPrint를 worker 이미지에, (b) 별도 Chromium/Gotenberg 서비스, (c) 브라우저 인쇄만. **(a)로 결정**(사용자 승인).
  - 새 의존성: Python `weasyprint`(+ pydyf, tinycss2 등)와 시스템 패키지 `libpango-1.0-0`, `libpangoft2-1.0-0`, `libharfbuzz-subset0`, `fontconfig`, `fonts-nanum`(한글).
  - API 이미지에는 넣지 않는다(`requirements-worker.txt`는 worker 전용). worker 이미지는 Ubuntu 24.04라 패키지를 그대로 쓸 수 있다.
  - 이미지 빌드 시 `import weasyprint`와 NanumGothic 설치를 확인한다.
- 흐름: 스캔이 `succeeded`/`partial`로 끝나면 worker가 HTML을 렌더링해 PDF로 바꾸고 `scan_reports`에 저장한다. 실패해도 스캔 결과에는 영향이 없고 `failed`와 오류가 기록된다.
  API는 `GET /scans/{id}/report`(상태), `report.pdf`(다운로드), `report.html`(즉시 렌더링), `POST /scans/{id}/report`(다시 생성, 감사 로그)를 제공한다.
- 리포트 HTML은 스캔 결과(외부 서버가 정한 문자열)를 담는다. 모든 값을 이스케이프하고, `report.html` 응답에 `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; img-src data:; sandbox`를 붙인다.
  대시보드는 이것을 `sandbox=""` iframe의 `srcdoc`으로만 보여준다(스크립트 차단, 별도 origin). blob URL로 새 탭에 열지 않는다(앱 origin을 물려받기 때문).
- 리포트 내용: 스캔 정보, 요약 수치, 심각도별 finding 수, 직전 스캔 대비 변화, finding 목록(리포트 생성 시점 상태), 열린 포트/서비스.

### D-040. Slack 알림 (선택 기능)
- `SLACK_WEBHOOK_URL`이 있을 때만 켜진다. 스캔이 끝나고 `new_finding` 중 `NOTIFY_MIN_SEVERITY`(기본 high) 이상이 있으면 1건 보낸다. 같은 결과로 재스캔하면 새 finding이 없으므로 다시 보내지 않는다.
- 기준선(첫 스캔)의 finding도 "새로 발견"이므로 알림 대상이다.
- 웹훅 URL은 `https://hooks.slack.com/`으로 시작해야 한다(설정 검증과 전송 직전 두 번 확인). 임의 URL로의 SSRF 통로가 되지 않게 하기 위해서다.
- 메시지의 finding 제목은 Slack mrkdwn 특수문자(`& < >`)를 이스케이프한다. 스캔 대상이 `<!channel>` 같은 문자열로 멘션을 유도하지 못하게 한다.
- 전송 실패는 예외 종류만 로그에 남긴다(URL이 로그에 남지 않게). 전송은 표준 라이브러리 `urllib`로 하며(새 의존성 없음) 타임아웃 5초. 보낸 경우 감사 로그 `notify.slack`.
- `PUBLIC_BASE_URL`이 있으면 메시지에 스캔 상세 링크를 넣는다.


## Phase 4: AWS 계정 연동

### D-041. 계정 등록과 AssumeRole (자격 증명은 worker에만)
- 계정마다 `account_id`, AssumeRole 역할 ARN, ExternalId, 대상 리전을 등록한다. 역할 ARN의 계정 ID는 `account_id`와 같아야 하고, 리전은 형식 검사 후 정렬·중복 제거(최대 30개).
- 장기 키를 저장하지 않는다. **worker**가 자기 기본 자격 증명(운영: EC2 인스턴스 프로파일)으로 대상 계정 역할을 `sts:AssumeRole`(+ ExternalId) 하고, 받은 임시 자격 증명은 메모리에서만 쓴다.
  ExternalId는 confused deputy 방지용이며 비밀번호처럼 다룬다: API 응답은 앞 2자와 길이만(`external_id_hint`), 감사 로그에는 바뀌었다는 사실만 남긴다.
- API 컨테이너에는 AWS 자격 증명을 넘기지 않는다(compose에서 worker에만 `AWS_*` 전달). 그래서 "연결 확인"도 worker 태스크(`asm.aws.verify`)로 하고, API는 결과를 최대 45초 기다린다.
  확인은 AssumeRole → GetCallerIdentity → 계정 ID 비교. 역할 ARN이나 ExternalId를 바꾸면 `verified_at`을 지운다.
- 대상 계정 권한: `docs/aws-iam-policy.json`(Describe/List/Get만). CloudFormation `deploy/aws/asm-readonly-role.yaml`이 같은 권한의 역할과 ExternalId 조건이 붙은 신뢰 정책을 만든다(두 파일이 같은지 테스트로 확인).
  `apigateway:GET`은 `*`가 아니라 `/restapis`, `/apis` 경로로만 허용한다. `*`이면 API 키 값(`/apikeys?includeValues=true`)까지 읽을 수 있기 때문이다.
- 새 의존성 `boto3`(사용자 승인): API·worker 공통 requirements. 테스트용 `moto`는 dev 전용(사용자 승인).
- 컨테이너에서 EC2 인스턴스 프로파일을 쓰려면 IMDSv2 hop limit을 2 이상으로 해야 한다(`deploy/README.md`).

### D-042. 수집 범위와 공인 IP의 성격
- 리전별: EC2(공인 IPv4/IPv6가 있는 인스턴스만), EIP, Security Group, ELB/ALB/NLB(internet-facing만), RDS(`PubliclyAccessible`만), API Gateway(REST, HTTP). 글로벌: CloudFront, S3(정책 상태·버킷/계정 Public Access Block·태그), Route53(퍼블릭 존의 A/AAAA/CNAME).
- 서비스·리전 단위(예: `ec2@ap-northeast-2`)로 오류를 격리한다. 한 단위가 실패해도 나머지는 저장하고 작업은 `partial`.
- IP 구분(`aws_resource_ips.kind`):
  - `dedicated`: EC2 공인 IP, EIP, NLB EIP. 계정에 고정된 IP라 자동 등록 대상(D-044).
  - `dynamic`: ALB, Classic ELB, 퍼블릭 RDS. AWS가 바꿀 수 있는 IP라 DNS를 해석해(타임아웃 5초) 매핑만 한다.
  - `dns_record`: Route53 레코드 값. 계정 소유가 아닐 수도 있어(외부 서비스를 가리키는 레코드) 매핑만 한다.
  - CloudFront, API Gateway는 IP를 풀지 않는다. 여러 고객이 공유하는 AWS 엣지 IP라 스캔·매핑 대상이 아니다.
- `dedicated`, `dynamic` IP는 `hosts` 행을 만들어 Assets에 바로 보이게 한다(스캔 전이라도). 사설 IP는 버린다(랩 모드 `SCAN_ALLOW_PRIVATE=true`일 때만 유지).

### D-043. 사라진 리소스 처리
- 최근 수집에서 보이지 않은 리소스는 `active=false`로 바꾸고 IP 매핑을 지운다. 단 **그 서비스·리전 수집이 성공했을 때만**이다. 권한 오류나 타임아웃 한 번으로 자산이 사라진 것처럼 보이지 않게 하기 위해서다.
- 계정에서 리전을 뺀 경우는 그 리전의 리소스를 비활성화한다.
- 행은 지우지 않는다(이력, Prowler finding이 참조).

### D-044. 전용 IP 자동 등록 (계정별 옵션, 기본 꺼짐)
- `dedicated` IP만 대상으로 한다(사용자 결정: "고정·전용 IP만"). ALB·RDS는 IP가 바뀌므로, CloudFront·API Gateway는 공유 IP이므로 제외.
- 등록: IP가 스코프 밖이면 `/32`(IPv6 `/128`) allow 규칙을 만들고, 대상이 없으면 대상(태그 `aws`, 계정 ID, 라벨=리소스 이름)을 만든다. 둘 다 `managed_by = "aws:<계정 등록 id>"`.
  - 사람이 만든 deny가 있으면 등록하지 않는다(deny 우선). 이미 사람이 만든 allow가 덮으면 규칙은 추가하지 않고 대상만 만든다.
  - 범위 정책(사설 대역 등) 위반 IP는 건너뛴다. 정기 스캔은 자동으로 켜지 않는다.
- **해제가 핵심**: 반납한 EIP는 다른 AWS 고객에게 재할당될 수 있다. 남겨 두면 남의 자산을 스캔하게 된다.
  - 수집에서 IP가 사라지면 자동 allow 규칙을 지운다. 단 그 계정의 모든 리전에서 `ec2`, `elbv2` 수집이 성공했을 때만(부분 실패면 보류하고 `stats.auto_register.skipped`에 이유를 남김).
  - 대상은 스캔 이력 때문에 지우지 않고 정기 스캔을 끄고 `last_schedule_error`에 이유를 남긴다. 스코프가 없으므로 새 스캔은 어차피 거부된다.
  - 옵션을 끄면 즉시 모두 해제한다. 계정을 삭제해도 해제한다.
- 모든 생성·해제는 감사 로그에 남는다(행위자 `system:aws-collector`, `managed_by`, 이유).

### D-045. Security Group × 스캔 결과 상관 분석
- 호스트 IP에 매핑된 활성 리소스(`dedicated`, `dynamic`)의 SG에서 **인터넷 전체(0.0.0.0/0, ::/0)에 열린 TCP(또는 전체 프로토콜) 인바운드 규칙**을 구한다. 특정 CIDR, prefix list, 다른 SG 출처는 "인터넷 개방"으로 보지 않는다.
- 판정(포트별, source=`aws`):
  - **확인된 노출** `aws-sg-exposure-confirmed`: SG가 열었고 스캔에서도 열림. 심각도: 민감 포트(DB, 원격 접속 등, `app/core/risk.py`) high, 웹 포트 info(대개 의도된 공개), 그 외 medium.
    같은 ip:port의 기존 finding(rule, nuclei, tlsx)은 **심각도를 한 단계 올린다**. 원래 값은 `evidence.aws_exposure.original_severity`에 두고 항상 그 값에서 계산하므로 반복 실행해도 계속 오르지 않고, 노출이 사라지면 원래대로 돌아간다.
  - **잠재 노출** `aws-sg-exposure-potential`: SG는 열었는데 스캔에서 열린 것을 보지 못함(`scan_state`: closed 또는 unverified). 민감 포트 medium, 그 외 low.
  - 한 규칙이 16개보다 많은 포트를 열면(전체 트래픽 포함) 포트별이 아니라 규칙당 1건 `aws-sg-wide-open`(medium, 범위 안에서 스캔으로 열린 포트 목록 포함). 범위 안의 열린 포트는 확인된 노출로도 기록한다.
- 더 이상 해당하지 않는 aws finding은 `fixed`로 바꾸고 메모를 남긴다.
- 실행 시점: 스캔 파이프라인의 위험 점수 계산 직전(스캔한 호스트), AWS 수집 직후(수집으로 바뀐 호스트). 상관 분석 결과도 위험 점수에 반영된다.
- 호스트 상세 API는 같은 계산으로 포트별 판정(`aws_exposures`)을 돌려준다.

### D-046. findings: 호스트 없는 finding 허용
- Prowler 결과는 IP가 아니라 리소스(S3 버킷, IAM, 계정 설정 등) 단위다. `findings.host_id`를 nullable로 바꾸고 `resource_id`(→ `aws_resources`)를 추가했다. CHECK: 둘 중 하나는 있어야 한다.
- 목록·내보내기·상세는 호스트를 outer join 한다. API의 `FindingOut.ip`는 nullable이고, 리소스 요약(`resource`: 계정, 리전, 유형, 이름, ARN, 태그)을 함께 준다.
- 위험 점수는 호스트 기준이므로 호스트 없는 finding은 점수에 들어가지 않는다.
- `source`에 `aws` 추가(`prowler`는 Phase 0부터 예약).

### D-047. Prowler (선택, 계정별 opt-in, 기본 꺼짐)
- worker 이미지의 **별도 venv**(`/opt/prowler`)에 Prowler 5.54.0을 설치한다(사용자 승인). 앱과 의존성 버전(boto3 등)이 충돌하지 않게 하기 위해서다. 버전은 `requirements-prowler.txt`로 고정.
  - 크기: 설치 직후 약 1.4GB. AWS 점검에 쓰지 않는 다른 클라우드 SDK(Azure, M365, GCP, OCI, Cloudflare, Huawei, StackIT, Scaleway, OpenStack, Okta, Linode)와 대시보드(dash, plotly)를 지워 줄인다. 실측: Prowler venv 476MB, worker 이미지 전체 1.74GB (이 venv가 가장 크다). kubernetes, alibabacloud는 Prowler가 시작할 때 import하므로 지우지 않는다.
- 실행: `run_tool`(리스트 인자, shell=False, 타임아웃 `PROWLER_TIMEOUT_S` 기본 2시간, 취소 확인)로 `prowler aws --role … --external-id … --filter-region … --status FAIL --output-formats json-ocsf`. Prowler가 AssumeRole을 직접 하고 자격 증명을 갱신한다.
  Prowler 프로세스에는 `AWS_*`, PATH, 프록시·CA 같은 최소 환경 변수만 넘긴다(ADMIN_TOKEN, DATABASE_URL 등 worker 비밀값 제외).
  scans 큐에서 돈다(오래 걸리므로 default 큐의 짧은 작업을 막지 않게).
- 결과: FAIL만 `findings(source=prowler)`로 저장. `resource_id`는 ARN으로 `aws_resources`를 찾고, 수집기가 모르는 ARN(IAM, CloudTrail 등)은 `details.stub=true`인 행을 만든다. 리소스가 호스트 하나에만 매핑되면 `host_id`도 채운다(위험 점수에 반영).
  fingerprint = sha256("prowler|check|arn|region"). 다음 실행에서 안 보이는 open finding은 `fixed`로 바꾼다. **실행이 실패하면(타임아웃, 권한 오류) 기존 결과를 건드리지 않는다.**
- 대상 역할에 `SecurityAudit`, `ViewOnlyAccess`가 필요하다(CloudFormation `EnableProwler=true`). 수집용 최소 권한 역할과는 권한 범위가 다르므로 계정별로 켠다.

### D-048. AWS 연동 검증: moto 서버 랩
- 실제 AWS 계정 없이 끝까지 확인하려고 랩 compose에 `motoserver/moto:5.2.7`(가짜 AWS API)을 추가했다. 랩 worker는 `AWS_ENDPOINT_URL=http://moto:5000`과 가짜 키를 쓴다(STS, 수집, Prowler 모두 moto로 감).
- `scripts/lab_seed_aws.py`가 EC2 + EIP `172.30.0.12`(랩 Redis 컨테이너 IP) + SG(6379, 22를 0.0.0.0/0에 개방)를 만든다. 스캔하면 6379는 "확인된 노출", 22는 "잠재 노출"이 된다.
  스크립트는 `AWS_ENDPOINT_URL`이 `http://moto`로 시작하지 않으면 실행을 거부한다(실제 AWS에 리소스를 만들지 않게). 인스턴스는 자동 공인 IP를 끈 서브넷에 띄운다(moto가 임의로 주는 공인 IP가 실제 인터넷 주소일 수 있어서).
- 한계: moto는 실제 AWS의 권한 오류, 페이지 크기, 스로틀링, 일부 응답 필드를 완전히 재현하지 않는다. **실제 AWS 계정에서는 아직 돌려보지 않았다.**

---

## Phase 5: 인증·인가 고도화

### D-049. OIDC: Keycloak 옵션 + Cognito 호환, SPA Authorization Code + PKCE
- IdP는 **Keycloak**을 compose 옵션(`--profile keycloak`)으로 제공하고, 같은 코드로 Cognito도 쓸 수 있게 했다 (사용자 선택: "Keycloak 옵션", 라이브러리 "PyJWT[crypto] + oidc-client-ts" 승인).
  Keycloak은 로컬에서 끝까지 확인할 수 있고, Cognito는 AWS 계정이 필요하다. **Cognito는 설정만 지원하고 실제로 돌려보지 않았다.**
- 흐름: 브라우저가 IdP에서 직접 토큰을 받는다(공개 클라이언트, PKCE S256, client secret 없음). API는 Bearer 액세스 토큰만 검증한다(BFF·세션 쿠키 없음 → CSRF 표면 없음).
  토큰은 메모리 + sessionStorage(탭을 닫으면 사라짐), 수명 5분(lab realm), refresh token으로 만료 60초 전 자동 갱신. WebSocket은 기존처럼 첫 메시지 `{"token"}`.
- 검증(`app/core/security.py::OidcVerifier`): 헤더의 alg가 허용 목록(기본 RS256, 비대칭만 설정 가능. HS*·none은 설정에서도 거부)에 없으면 키를 찾기 전에 거부.
  JWKS는 캐시(10분)하고 모르는 kid면 한 번 다시 받는다(키 롤오버). iss 정확히 일치, aud(Cognito는 `OIDC_AUDIENCE_CLAIM=client_id` + `token_use=access`), exp/iat/sub 필수, nbf, 시계 오차 30초.
- `OIDC_ISSUER`(토큰의 iss = 브라우저가 보는 공개 주소)와 `OIDC_JWKS_URL`(API 컨테이너가 닿는 내부 주소)을 분리했다. 컨테이너에서 공개 주소에 닿지 않는 경우가 많아서다.
- Keycloak 옵션은 대시보드와 **같은 출처의 `/idp/`** 로 프록시한다(frontend nginx). CSP `connect-src 'self'`를 그대로 유지하고 CORS 설정이 필요 없다. 관리 콘솔(`/idp/admin/`)은 이 경로로 내보내지 않고 `127.0.0.1:8081`로만 연다.
  다른 출처의 IdP(Cognito)는 `CSP_CONNECT_EXTRA`로 connect-src에 추가한다. frontend nginx 설정은 이를 위해 envsubst 템플릿이 됐다.
- 결과적으로 **대시보드는 `ASM_WEB_URL`과 같은 주소로 접속해야** SSO가 된다 (예: `localhost`와 `127.0.0.1`은 다른 출처).
- Keycloak 랩 realm(`deploy/keycloak/realm-asm.json`): 공개 클라이언트 `asm-web`(PKCE 필수, direct grant 끔, fullScopeAllowed 끔), audience 매퍼로 `aud=asm-api` 추가(Keycloak 기본 aud는 `account`), 테스트 사용자 4명(id 고정).
  비밀번호는 파일에 없고 `${ASM_LAB_USER_PASSWORD}` 자리표시자로 `.env`에서 넣는다. `start-dev`(내장 H2)이므로 운영용이 아니다.
- 이미지: compose 기본은 공식 `quay.io/keycloak/keycloak:26.4`. 이 개발 샌드박스는 quay.io가 막혀 있어 같은 프로젝트의 Docker Hub 미러 `keycloak/keycloak:26.4`(`KEYCLOAK_IMAGE`)로 검증했다.

### D-050. ADMIN_TOKEN은 break-glass 전용
- ADMIN_TOKEN은 IdP 장애 등 비상시 관리자 접근용으로만 남겼다. 로그인 화면에서 접혀 있고, 사용 시 actor는 `break-glass`, auth_method는 `break_glass`.
- 사용할 때마다 기록하면 로그가 넘치므로 **같은 IP에서 15분에 한 번** `auth.break_glass` 감사 로그와 WARNING 로그를 남긴다 (DB로 판단하므로 API 프로세스가 여럿이어도 동작).
- `BREAK_GLASS_ENABLED=false`면 완전히 끈다(ADMIN_TOKEN 불필요). OIDC도 break-glass도 없으면 기동하지 않는다.
- 기존 감사 로그 actor `admin`(Phase 1~4)은 그대로 두었다.

### D-051. 인가는 앱 DB, 역할 3단계, 첫 로그인은 권한 없음
- IdP는 인증만 한다. 역할·팀은 앱 DB(`users.role`, `team_members`)에 두고 관리자가 Users & Teams 화면에서 지정한다 (사용자 선택: "앱 DB + admin 화면"). IdP 그룹 매핑을 하지 않은 이유: IdP마다 claim 형식이 다르고, 권한 변경이 즉시 반영되어야 해서(토큰 만료를 기다리지 않음).
- 사용자는 `(issuer, sub)`로 식별하고 첫 요청 때 만든다(`role=NULL` → `/me` 외 전부 403, UI는 "권한이 없습니다"). 프로필(email, name, username)은 토큰 값으로 갱신, `last_login_at`은 5분에 한 번만 쓴다.
- 부트스트랩: `OIDC_INITIAL_ADMINS`의 이메일은 **첫 로그인 때만, email_verified=true일 때만** admin이 된다. 또는 break-glass로 들어가 지정한다.
- 역할: viewer(조회) < operator(+ 스캔 실행·취소, 리포트 재생성, Finding 상태 변경) < admin(전체: 대상·스코프·설정·AWS·사용자/팀·감사 로그) (사용자 선택: "요청서대로").
- 엔드포인트마다 `require_role(...)`(또는 `Viewer`/`Operator`/`Admin` 주석 타입)을 선언한다. `/me`만 `require_authenticated()`. 비활성 사용자는 모든 요청 403(`account_disabled`).
- 관리자는 자기 자신의 역할을 낮추거나 비활성화할 수 없다(409, 마지막 관리자가 잠기는 사고 방지).
- 권한 매트릭스 테스트(`tests/test_permissions.py`): OpenAPI의 모든 (메서드, 경로)가 MATRIX에 있어야 하고, 역할 없음/viewer/operator/admin/break-glass 토큰으로 전부 호출해 최소 역할 미만은 403, 이상은 403이 아님을 확인한다. 선언이 빠진 라우트는 "역할 없음" 행에서 잡힌다. WebSocket도 같은 검증(viewer 이상 + 팀 스코프).

### D-052. 팀 스코프: 팀 소유 allow 규칙이 가시 범위
- `scope_rules.owner_team_id`(→ teams, RESTRICT). NULL은 전역 규칙. 팀을 지우려면 그 팀 규칙을 먼저 지워야 한다(409).
- 관리자가 아닌 사용자는 "자기 팀 allow 규칙 안에 있고 **어떤** deny 규칙(전역·다른 팀 포함)에도 걸리지 않는" 것만 본다 (`app/services/visibility.py`, SQL `<<=`/`&&`).
  - 호스트·IP: `ip <<= 팀 allow AND NOT ip <<= deny`. 대상(CIDR): 대역 전체가 팀 allow 안이고 deny와 전혀 겹치지 않아야 한다.
  - 적용: 대상, 스캔(목록·상세·취소·리포트·WebSocket·실행 요청), 호스트, finding(목록·상태 변경), 변화, 개요 숫자, CSV 내보내기, 스코프 목록(자기 팀 규칙만).
  - 호스트 없는 AWS finding(Prowler)과 AWS 화면 전체는 관리자 전용.
  - 범위 밖 객체는 **404**(존재 여부를 드러내지 않음).
- 팀이 없거나 팀 allow가 없으면 아무것도 보이지 않는다(기본 거부).
- 스캔 실행 시점의 스코프 강제(API 1차 + worker 2차, D-00x)는 전역 규칙 기준으로 그대로다. 팀 규칙도 allow 규칙이므로 스캔 허용 범위에 포함된다. 팀 가시성은 "누가 보고 요청할 수 있는가"만 정한다.
- 팀 소속을 바꾸면 다음 요청부터 바로 반영된다(토큰에 팀을 넣지 않음).

### D-053. 감사 로그 조회
- `GET /audit-logs`(필터: actor 정확히 일치, action 접두어 — 와일드카드 이스케이프, object_type, object_id, since/until), `GET /audit-logs/facets`, `GET /export/audit.csv`(내보내기 자체도 `export.audit`로 기록). 전부 admin.
- 새 감사 이벤트: `user.created`, `user.update`(바뀐 필드의 from/to), `team.create/update/delete`, `auth.break_glass`, `export.audit`. 스코프 생성·삭제 detail에 `owner_team_id` 추가.
- actor는 OIDC 사용자의 이메일(없으면 username, sub). 사용자 이메일이 IdP에서 바뀌면 이후 로그의 actor도 바뀐다(과거 로그는 그대로).
