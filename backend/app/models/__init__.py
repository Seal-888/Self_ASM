"""모든 모델을 여기서 import해서 Alembic autogenerate와 관계 해석이 가능하게 한다."""

from app.models.app_setting import AppSetting
from app.models.asset import Certificate, Host, Service, WebEndpoint
from app.models.audit import AuditLog
from app.models.aws import AwsAccount, AwsJob, AwsResource, AwsResourceIp
from app.models.finding import Finding
from app.models.scan import Change, ScanJob, ScanReport, ScanSnapshot
from app.models.scope import ScopeRuleModel
from app.models.target import Target
from app.models.user import Team, User, team_members

__all__ = [
    "AppSetting",
    "AuditLog",
    "AwsAccount",
    "AwsJob",
    "AwsResource",
    "AwsResourceIp",
    "Certificate",
    "Change",
    "Finding",
    "Host",
    "ScanJob",
    "ScanReport",
    "ScanSnapshot",
    "ScopeRuleModel",
    "Service",
    "Target",
    "Team",
    "User",
    "team_members",
    "WebEndpoint",
]
