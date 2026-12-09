// AWS 리소스 표시 공용 컴포넌트 (Assets, Findings, AWS 화면)
import type { AwsResourceRef } from "../api/types";
import { Badge, cx } from "./ui";

export const RESOURCE_TYPE_LABEL: Record<string, string> = {
  ec2_instance: "EC2",
  eip: "Elastic IP",
  security_group: "Security Group",
  alb: "ALB",
  nlb: "NLB",
  gwlb: "GWLB",
  elb: "Classic ELB",
  rds: "RDS",
  apigw_rest: "API GW (REST)",
  apigw_http: "API GW (HTTP)",
  cloudfront: "CloudFront",
  s3_bucket: "S3",
  route53_record: "Route53",
};

export const IP_KIND_LABEL: Record<string, { label: string; hint: string; cls: string }> = {
  dedicated: { label: "전용", hint: "계정 전용 고정 IP (EC2 공인 IP, EIP, NLB EIP). 자동 등록 대상", cls: "bg-sky-950 text-sky-300 border border-sky-900" },
  dynamic: { label: "유동", hint: "AWS가 바꿀 수 있는 IP (ALB, Classic ELB, 퍼블릭 RDS의 DNS 해석 결과). 매핑만", cls: "bg-slate-800 text-slate-300 border border-slate-700" },
  dns_record: { label: "DNS", hint: "Route53 레코드 값. 계정 소유가 아닐 수도 있음. 매핑만", cls: "bg-slate-900 text-slate-400 border border-slate-700" },
};

export function typeLabel(t: string) {
  return RESOURCE_TYPE_LABEL[t] ?? t;
}

export function IpKindBadge({ kind }: { kind: string | null | undefined }) {
  if (!kind) return null;
  const k = IP_KIND_LABEL[kind] ?? { label: kind, hint: kind, cls: "bg-slate-800 text-slate-300" };
  return (
    <Badge className={k.cls} title={k.hint}>
      {k.label}
    </Badge>
  );
}

export function TagList({ tags, max = 4 }: { tags: Record<string, string>; max?: number }) {
  const entries = Object.entries(tags).filter(([k]) => k !== "Name");
  if (entries.length === 0) return null;
  const shown = entries.slice(0, max);
  return (
    <div className="flex flex-wrap gap-1">
      {shown.map(([k, v]) => (
        <span key={k} className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[11px] text-slate-400" title={`${k}=${v}`}>
          {k}={v.length > 24 ? `${v.slice(0, 24)}…` : v}
        </span>
      ))}
      {entries.length > max && <span className="text-[11px] text-slate-500">+{entries.length - max}</span>}
    </div>
  );
}

/** 호스트 목록의 "AWS" 열: 대표 리소스 1개 + 나머지 개수 */
export function AwsCell({ refs }: { refs: AwsResourceRef[] }) {
  if (refs.length === 0) return <span className="text-slate-600">—</span>;
  const main = refs[0];
  const types = [...new Set(refs.map((r) => typeLabel(r.resource_type)))];
  return (
    <div className="space-y-1" data-testid="aws-cell">
      <div className="flex flex-wrap items-center gap-1.5">
        <Badge className="bg-amber-950/70 text-amber-200 border border-amber-900/70" title={`AWS 계정 ${main.account_id}${main.account_name ? ` (${main.account_name})` : ""}`}>
          AWS {main.account_name ?? main.account_id}
        </Badge>
        <IpKindBadge kind={main.ip_kind} />
      </div>
      <div className="text-xs text-slate-400">
        {types.join(" · ")} <span className="text-slate-500">· {main.region}</span>
      </div>
      {main.name && <div className="max-w-[16rem] truncate text-xs text-slate-300" title={main.name}>{main.name}</div>}
    </div>
  );
}

/** Finding에 붙은 AWS 리소스 (Prowler 등 호스트가 없는 finding) */
export function ResourceRef({ resource, className }: { resource: AwsResourceRef; className?: string }) {
  return (
    <div className={cx("min-w-0", className)}>
      <div className="flex flex-wrap items-center gap-1.5">
        <Badge className="bg-amber-950/70 text-amber-200 border border-amber-900/70">{typeLabel(resource.resource_type)}</Badge>
        <span className="truncate text-sm text-slate-200">{resource.name ?? resource.arn.split(/[:/]/).pop()}</span>
      </div>
      <div className="truncate font-mono text-[11px] text-slate-500" title={resource.arn}>
        {resource.account_id} · {resource.region}
      </div>
    </div>
  );
}
