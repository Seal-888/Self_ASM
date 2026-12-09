"""대상 계정 AssumeRole과 입력 검증 (D-041).

- 운영 계정의 장기 키를 저장하지 않는다. worker의 기본 자격 증명(인스턴스 프로파일)으로 대상 계정의
  읽기 전용 역할을 AssumeRole하고, 신뢰 정책의 sts:ExternalId 조건으로 confused deputy를 막는다.
- 받은 임시 자격 증명은 메모리에서만 쓰고 저장하지 않는다.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

ACCOUNT_RE = re.compile(r"^\d{12}$")
ROLE_ARN_RE = re.compile(r"^arn:(aws|aws-cn|aws-us-gov):iam::(\d{12}):role/[\w+=,.@/-]{1,512}$")
EXTERNAL_ID_RE = re.compile(r"^[\w+=,.@:/-]{2,1224}$")
REGION_RE = re.compile(r"^[a-z]{2}(-gov|-iso[a-z]?)?-[a-z]+-\d$")
MAX_REGIONS = 30


class AwsInputError(ValueError):
    def __init__(self, field: str, message: str):
        super().__init__(message)
        self.field = field
        self.message = message


@dataclass(frozen=True)
class AccountInput:
    account_id: str
    role_arn: str
    external_id: str
    regions: list[str]


def validate_account(account_id: str, role_arn: str, external_id: str, regions: list[str]) -> AccountInput:
    account_id = account_id.strip()
    if not ACCOUNT_RE.match(account_id):
        raise AwsInputError("account_id", "account_id는 12자리 숫자여야 합니다.")
    m = ROLE_ARN_RE.match(role_arn.strip())
    if not m:
        raise AwsInputError("role_arn", "role_arn 형식이 올바르지 않습니다 (arn:aws:iam::<계정>:role/<이름>).")
    if m.group(2) != account_id:
        raise AwsInputError("role_arn", "role_arn의 계정 ID가 account_id와 다릅니다.")
    if not EXTERNAL_ID_RE.match(external_id):
        raise AwsInputError("external_id", "external_id는 2~1224자의 영문, 숫자, +=,.@:/-_ 만 쓸 수 있습니다.")
    cleaned = sorted({r.strip() for r in regions if r.strip()})
    if not cleaned:
        raise AwsInputError("regions", "리전을 하나 이상 지정하세요.")
    if len(cleaned) > MAX_REGIONS:
        raise AwsInputError("regions", f"리전은 최대 {MAX_REGIONS}개입니다.")
    bad = [r for r in cleaned if not REGION_RE.match(r)]
    if bad:
        raise AwsInputError("regions", f"알 수 없는 리전 형식: {', '.join(bad)}")
    return AccountInput(account_id, role_arn.strip(), external_id, cleaned)


def boto_config(timeout_s: int):
    from botocore.config import Config

    return Config(connect_timeout=min(10, timeout_s), read_timeout=timeout_s, retries={"mode": "standard", "max_attempts": 5},
                  user_agent_extra="aws-asm")  # fmt: skip


def assume_role(role_arn: str, external_id: str, *, sts_region: str, session_name: str, timeout_s: int = 30):
    """대상 계정의 boto3 Session. 기본 체인의 자격 증명으로 STS AssumeRole을 호출한다."""
    import boto3

    sts = boto3.client("sts", region_name=sts_region, config=boto_config(timeout_s))
    creds = sts.assume_role(RoleArn=role_arn, RoleSessionName=session_name, ExternalId=external_id, DurationSeconds=3600)["Credentials"]
    return boto3.Session(
        aws_access_key_id=creds["AccessKeyId"],
        aws_secret_access_key=creds["SecretAccessKey"],
        aws_session_token=creds["SessionToken"],
    )


def caller_account(session, *, sts_region: str, timeout_s: int = 30) -> str:
    return session.client("sts", region_name=sts_region, config=boto_config(timeout_s)).get_caller_identity()["Account"]


def describe_error(e: Exception) -> str:
    """사용자에게 보여줄 오류 문자열. botocore ClientError는 코드와 메시지만 남긴다(자격 증명 값은 들어가지 않는다)."""
    from botocore.exceptions import BotoCoreError, ClientError

    if isinstance(e, ClientError):
        err = e.response.get("Error", {})
        return f"{err.get('Code', 'ClientError')}: {err.get('Message', '')}"[:500]
    if isinstance(e, BotoCoreError):
        return f"{type(e).__name__}: {e}"[:500]
    return f"{type(e).__name__}: {e}"[:500]
