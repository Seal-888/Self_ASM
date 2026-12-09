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
