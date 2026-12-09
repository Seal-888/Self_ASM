# 배포 가이드: 스캐너 전용 EC2

> Phase 1 기준. worker 이미지는 스캐너 4종을 Go 소스로 빌드하므로 첫 빌드에 5~10분 걸립니다(이후에는 캐시).

## 1. 인프라
| 항목 | 권장값 |
|---|---|
| 인스턴스 | Ubuntu 24.04, t3.medium 이상 (deep 스캔이 잦으면 c6i.large) |
| 네트워크 | 별도 VPC, 퍼블릭 서브넷, **Elastic IP** (스캐너 출발지 IP 고정) |
| 인바운드 SG | **없음** (SSH도 열지 않고 SSM Session Manager 사용) |
| 아웃바운드 SG | 전체 허용 (스캔 트래픽) |
| IAM | `AmazonSSMManagedInstanceCore` (+ Phase 4: 대상 계정 역할에 대한 `sts:AssumeRole`, 아래 6절) |
| 디스크 | gp3 30GB+, 암호화 |

## 2. 설치
```bash
sudo apt-get update && sudo apt-get install -y docker.io docker-compose-v2 git
sudo usermod -aG docker ubuntu   # 재로그인 필요
git clone <repo> aws-asm && cd aws-asm
cp .env.example .env && chmod 600 .env   # 값 수정, ASM_ENV=prod 권장
docker compose up -d --build
```

## 3. 대시보드 접속 (SSM 포트 포워딩)
```bash
aws ssm start-session --target <instance-id> \
  --document-name AWS-StartPortForwardingSession \
  --parameters '{"portNumber":["8080"],"localPortNumber":["8080"]}'
```
접속 후 브라우저에서 http://127.0.0.1:8080 을 엽니다.

## 4. 네트워크 요구사항 (스캐너 EC2 아웃바운드)
| 용도 | 대상 |
|---|---|
| 이미지 빌드 | Docker Hub, PyPI, archive.ubuntu.com, proxy.golang.org, sum.golang.org |
| nuclei 템플릿 업데이트 (워커 기동 시) | api.github.com, github.com, objects.githubusercontent.com |
| 스캔 | 스코프에 등록한 대상 대역 |
| AWS 연동 (Phase 4) | sts.amazonaws.com(또는 리전 STS), 각 대상 리전의 ec2/elasticloadbalancing/rds/apigateway 엔드포인트, cloudfront, s3, route53 |

템플릿을 업데이트할 수 없는 환경이면 `NUCLEI_AUTO_UPDATE_TEMPLATES=false`로 두고, `nuclei-templates` 볼륨에 템플릿을 직접 넣으세요.
템플릿이 없어도 quick 스캔과 자체 규칙은 동작합니다.

## 5. 운영 메모
- AWS 침투 테스트 정책: 자기 계정 리소스 대상 포트/취약점 스캔은 대부분 사전 승인이 필요 없지만, DoS와 과도한 트래픽은 금지입니다. 최신 정책을 확인하세요.
- 스캐너 EIP를 보안팀과 공유해서 GuardDuty나 WAF 알람의 오탐을 줄이세요.
- 백업: `docker compose exec postgres pg_dump -U asm asm > backup.sql` (Phase 3에서 자동화)

## 6. AWS 연동 (Phase 4)
ASM worker가 대상 계정의 읽기 전용 역할을 AssumeRole 합니다 (docs/DECISIONS.md D-041). API 컨테이너에는 AWS 자격 증명이 없습니다.

1. **스캐너 EC2의 인스턴스 프로파일 역할**(예: `aws-asm-worker`)에 다음 정책을 붙입니다. 대상 역할만 지정하세요.
   ```json
   {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
     "Resource": ["arn:aws:iam::<대상계정>:role/aws-asm-readonly"]}]}
   ```
2. **IMDSv2 hop limit**: worker는 컨테이너 안에서 인스턴스 메타데이터로 자격 증명을 받습니다. 컨테이너는 홉이 하나 늘어나므로 2 이상이어야 합니다.
   ```bash
   aws ec2 modify-instance-metadata-options --instance-id <id> --http-tokens required --http-put-response-hop-limit 2
   ```
3. **대상 계정마다** CloudFormation `deploy/aws/asm-readonly-role.yaml`을 배포합니다(`TrustedPrincipalArn` = 위 역할 ARN, `ExternalId` = 대시보드에서 생성한 값). Prowler를 쓰면 `EnableProwler=true`.
4. EC2가 아닌 곳에서 돌리면 `.env`에 `AWS_ACCESS_KEY_ID`/`AWS_SECRET_ACCESS_KEY`(sts:AssumeRole 권한만 가진 키)를 넣습니다. 값은 worker 컨테이너에만 전달됩니다.

worker 이미지는 Prowler 전용 venv(`/opt/prowler`)를 포함해 커집니다(docs/DECISIONS.md D-047).

## 7. SSO (OIDC, Phase 5)
API는 OIDC 액세스 토큰(JWT)을 검증하고, 대시보드는 Authorization Code + PKCE로 로그인합니다 (docs/DECISIONS.md D-049~D-052).
역할과 팀은 앱의 **Users & Teams** 화면에서 관리자가 지정합니다. ADMIN_TOKEN은 비상 접근(break-glass) 전용입니다.

**공통 규칙**
- 대시보드는 `ASM_WEB_URL`(IdP에 등록한 리다이렉트 주소)과 정확히 같은 주소로 접속합니다. 다른 호스트명으로 들어오면 SSO가 동작하지 않습니다.
- 첫 관리자: `OIDC_INITIAL_ADMINS=<이메일>`(IdP가 email_verified=true로 주는 경우만, 첫 로그인 때만) 또는 비상 접근 토큰으로 들어가 지정.
- IdP가 안정적으로 운영되면 `BREAK_GLASS_ENABLED=false`를 검토하세요. 켜 두는 경우 ADMIN_TOKEN은 금고에 보관하고, 감사 로그의 `auth.break_glass`를 모니터링합니다.

### 7.1 Keycloak (compose 옵션, 랩·평가용)
```bash
# .env
OIDC_ISSUER=http://localhost:8080/idp/realms/asm
OIDC_JWKS_URL=http://keycloak:8080/idp/realms/asm/protocol/openid-connect/certs
OIDC_AUDIENCE=asm-api
OIDC_CLIENT_ID=asm-web
OIDC_INITIAL_ADMINS=admin@asm.local
ASM_WEB_URL=http://localhost:8080
KEYCLOAK_ADMIN_PASSWORD=<임의 값>
KEYCLOAK_LAB_USER_PASSWORD=<임의 값>

docker compose --profile keycloak up -d --build
```
- Keycloak은 대시보드와 같은 출처의 `/idp/`로 프록시됩니다. 관리 콘솔은 `http://localhost:8081/idp/admin`(로컬 바인딩)에서만 엽니다.
- `start-dev`(내장 DB) 모드이므로 운영에 쓰지 마세요. 운영은 외부 DB와 TLS를 갖춘 별도 Keycloak을 두고, realm 파일(`deploy/keycloak/realm-asm.json`)의 클라이언트 설정(공개 클라이언트, PKCE S256, audience 매퍼)만 옮기면 됩니다.
- quay.io에 닿지 않는 환경이면 `KEYCLOAK_IMAGE=keycloak/keycloak:26.4`(Docker Hub 미러).

### 7.2 Amazon Cognito (설정만 지원, 실제 환경에서 검증 안 됨)
1. 사용자 풀 + 앱 클라이언트 생성: **클라이언트 시크릿 없음**, 허용 OAuth 흐름 Authorization code grant, 범위 `openid email profile`,
   콜백 URL `https://<대시보드>/auth/callback`, 로그아웃 URL `https://<대시보드>/login`. 호스팅 UI(도메인)를 켭니다.
2. `.env`
   ```bash
   OIDC_ISSUER=https://cognito-idp.<region>.amazonaws.com/<user-pool-id>
   OIDC_AUDIENCE=<앱 클라이언트 ID>
   OIDC_AUDIENCE_CLAIM=client_id      # Cognito 액세스 토큰에는 aud가 없고 client_id가 있다
   OIDC_CLIENT_ID=<앱 클라이언트 ID>
   OIDC_SCOPE=openid email profile
   ASM_WEB_URL=https://<대시보드>
   CSP_CONNECT_EXTRA=https://cognito-idp.<region>.amazonaws.com https://<domain>.auth.<region>.amazoncognito.com
   ```
   `OIDC_JWKS_URL`은 비워 두면 discovery 문서에서 찾습니다(API 컨테이너가 인터넷의 Cognito에 닿아야 함).
3. 주의: Cognito **액세스 토큰에는 email claim이 없습니다**. 그래서 사용자 목록·감사 로그에 이메일 대신 `username`(또는 sub)이 보이고, `OIDC_INITIAL_ADMINS`는 동작하지 않습니다.
   첫 관리자는 비상 접근 토큰으로 들어가 지정하세요. (미검증 항목: 실제 Cognito 토큰 형식, 로그아웃 엔드포인트 동작)
