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

### D-009. worker 컨테이너 권한
- **결정**: `cap_drop: [ALL]` 후 `NET_RAW`, `NET_ADMIN`만 추가한다. `privileged`나 host network는 쓰지 않는다.
- **이유**: naabu SYN 스캔에 raw socket이 필요하다. 그 외 권한은 필요 없다.
- **참고**: Phase 1에서 SYN 스캔이 컨테이너 NAT 때문에 불안정하면 connect 스캔(`-s c`)으로 대체하는 옵션을 둔다.

### D-010. 스캐너 바이너리 설치 방식
- **결정**: nmap은 배포판 패키지로 설치한다. naabu, httpx, tlsx, nuclei는 GitHub 공식 릴리스 zip을 **버전 고정 + SHA256 검증**으로 설치한다(Phase 1).
  nuclei 템플릿은 이미지에 굽지 않고 볼륨에 두고 `nuclei -update-templates`로 갱신한다.
- **이유**: 재현 가능한 빌드와 공급망 무결성. 템플릿은 자주 바뀌므로 이미지 재빌드와 분리한다.

### D-011. 의존성 고정
- **결정**: `requirements.in`(직접 의존성) → `requirements.txt`(pip freeze로 전체 고정). 프론트는 `package-lock.json`.
- **되돌릴 조건**: 팀이 uv나 pip-tools를 선호하면 `uv pip compile`로 바꾼다.

### D-012. 테스트 클라이언트: httpx2
- **맥락**: 현재 Starlette는 `httpx` 기반 TestClient에 지원 중단 경고를 내고 `httpx2`를 권장한다.
- **결정**: 개발 의존성은 `httpx2`를 쓴다. 런타임 의존성에는 HTTP 클라이언트를 넣지 않는다.
