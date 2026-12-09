# 배포 가이드: 스캐너 전용 EC2

> Phase 0 기준 초안입니다. Phase 1에서 스캐너 설치를 검증한 뒤 보완합니다.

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

## 4. 운영 메모
- AWS 침투 테스트 정책: 자기 계정 리소스 대상 포트/취약점 스캔은 대부분 사전 승인이 필요 없지만, DoS와 과도한 트래픽은 금지입니다. 최신 정책을 확인하세요.
- 스캐너 EIP를 보안팀과 공유해서 GuardDuty나 WAF 알람의 오탐을 줄이세요.
- 백업: `docker compose exec postgres pg_dump -U asm asm > backup.sql` (Phase 3에서 자동화)
