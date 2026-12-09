# 배포 가이드: 스캐너 전용 EC2

> Phase 1 기준. worker 이미지는 스캐너 4종을 Go 소스로 빌드하므로 첫 빌드에 5~10분 걸립니다(이후에는 캐시).

## 1. 인프라
| 항목 | 권장값 |
|---|---|
| 인스턴스 | Ubuntu 24.04, t3.medium 이상 (deep 스캔이 잦으면 c6i.large) |
| 네트워크 | 별도 VPC, 퍼블릭 서브넷, **Elastic IP** (스캐너 출발지 IP 고정) |
| 인바운드 SG | **없음** (SSH도 열지 않고 SSM Session Manager 사용) |
| 아웃바운드 SG | 전체 허용 (스캔 트래픽) |
| IAM | `AmazonSSMManagedInstanceCore` (+ Phase 4: 대상 계정 AssumeRole 권한) |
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

템플릿을 업데이트할 수 없는 환경이면 `NUCLEI_AUTO_UPDATE_TEMPLATES=false`로 두고, `nuclei-templates` 볼륨에 템플릿을 직접 넣으세요.
템플릿이 없어도 quick 스캔과 자체 규칙은 동작합니다.

## 5. 운영 메모
- AWS 침투 테스트 정책: 자기 계정 리소스 대상 포트/취약점 스캔은 대부분 사전 승인이 필요 없지만, DoS와 과도한 트래픽은 금지입니다. 최신 정책을 확인하세요.
- 스캐너 EIP를 보안팀과 공유해서 GuardDuty나 WAF 알람의 오탐을 줄이세요.
- 백업: `docker compose exec postgres pg_dump -U asm asm > backup.sql` (Phase 3에서 자동화)
