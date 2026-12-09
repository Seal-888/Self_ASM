import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { api, ApiError, errorMessage, unwrap } from "../api/client";
import type { AwsAccount, AwsJob } from "../api/types";
import { IpKindBadge, RESOURCE_TYPE_LABEL, TagList, typeLabel } from "../components/aws";
import {
  Badge,
  Button,
  Card,
  EmptyState,
  Field,
  InlineError,
  Input,
  JsonView,
  Modal,
  PageHeader,
  Pagination,
  QueryView,
  ScanStatusBadge,
  Select,
  Table,
  cx,
  td,
  th,
} from "../components/ui";
import { fmtDate, fmtDuration, fmtRelative } from "../lib/format";
import { Link, useSearchParams } from "../router";

const ACTIVE = new Set(["queued", "running"]);
const REGION_RE = /^[a-z]{2}(-gov|-iso[a-z]?)?-[a-z]+-\d$/;
const COMMON_REGIONS = ["ap-northeast-2", "ap-northeast-1", "us-east-1", "us-west-2", "eu-west-1"];

function randomExternalId() {
  const b = new Uint8Array(24);
  crypto.getRandomValues(b);
  return "asm-" + Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
}

function Switch({ on, label, onChange, disabled }: { on: boolean; label: string; onChange: (v: boolean) => void; disabled?: boolean }) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={on}
      aria-label={label}
      disabled={disabled}
      onClick={() => onChange(!on)}
      className={cx("relative h-5 w-9 shrink-0 rounded-full transition-colors disabled:opacity-50", on ? "bg-sky-600" : "bg-slate-700")}
    >
      <span className={cx("absolute top-0.5 h-4 w-4 rounded-full bg-white transition-all", on ? "left-[18px]" : "left-0.5")} />
    </button>
  );
}

// ── 설정 안내 ──
function SetupGuide({ externalId }: { externalId: string }) {
  const cmd = [
    "aws cloudformation deploy \\",
    "  --template-file deploy/aws/asm-readonly-role.yaml \\",
    "  --stack-name aws-asm-readonly --capabilities CAPABILITY_NAMED_IAM \\",
    "  --parameter-overrides \\",
    "    TrustedPrincipalArn=<ASM worker 역할 ARN> \\",
    `    ExternalId=${externalId || "<ExternalId>"}`,
  ].join("\n");
  return (
    <details className="rounded-lg border border-slate-800 bg-slate-950/60 px-4 py-3 text-sm text-slate-300" data-testid="aws-setup-guide">
      <summary className="cursor-pointer font-medium text-slate-200">대상 계정 설정 방법 (읽기 전용 역할 만들기)</summary>
      <ol className="mt-3 list-decimal space-y-2 pl-5 text-slate-400">
        <li>
          수집 대상 계정에 CloudFormation 템플릿 <code className="text-slate-200">deploy/aws/asm-readonly-role.yaml</code>을 배포합니다. 권한은{" "}
          <code className="text-slate-200">docs/aws-iam-policy.json</code>과 같습니다 (Describe/List/Get 전용, 쓰기 권한 없음).
        </li>
        <li>
          <span className="text-slate-200">TrustedPrincipalArn</span>은 ASM worker가 쓰는 IAM 역할(EC2 인스턴스 프로파일 권장)입니다. 신뢰 정책은 아래
          ExternalId가 일치할 때만 AssumeRole을 허용합니다.
        </li>
        <li>Prowler 점검까지 하려면 템플릿의 EnableProwler=true로 배포합니다 (SecurityAudit, ViewOnlyAccess 추가).</li>
        <li>스택 출력의 RoleArn을 아래에 입력하고 등록한 뒤 "연결 확인"을 누릅니다.</li>
      </ol>
      <pre className="mt-3 overflow-x-auto rounded-md border border-slate-800 bg-slate-950 p-3 font-mono text-xs text-slate-300">{cmd}</pre>
    </details>
  );
}

// ── 등록 ──
function AccountForm() {
  const qc = useQueryClient();
  const [accountId, setAccountId] = useState("");
  const [name, setName] = useState("");
  const [roleArn, setRoleArn] = useState("");
  const [externalId, setExternalId] = useState("");
  const [regions, setRegions] = useState("ap-northeast-2");
  const [autoRegister, setAutoRegister] = useState(false);
  const [prowler, setProwler] = useState(false);
  const [touched, setTouched] = useState(false);

  const regionList = [...new Set(regions.split(/[,\s]+/).filter(Boolean))];
  const errors: Record<string, string | null> = {
    account_id: /^\d{12}$/.test(accountId.trim()) ? null : "12자리 숫자",
    role_arn: (() => {
      const m = /^arn:aws[a-z-]*:iam::(\d{12}):role\/.+$/.exec(roleArn.trim());
      if (!m) return "arn:aws:iam::<계정>:role/<이름> 형식";
      return m[1] === accountId.trim() ? null : "역할 ARN의 계정 ID가 위 계정 ID와 다릅니다";
    })(),
    external_id: /^[\w+=,.@:/-]{2,1224}$/.test(externalId) ? null : "2자 이상, 영문·숫자·+=,.@:/-_ (생성 버튼 권장)",
    regions: regionList.length === 0 ? "리전을 하나 이상" : regionList.find((r) => !REGION_RE.test(r)) ? `알 수 없는 리전: ${regionList.find((r) => !REGION_RE.test(r))}` : null,
  };
  const valid = Object.values(errors).every((e) => e === null);
  const show = (k: string) => (touched ? errors[k] : null);

  const create = useMutation({
    mutationFn: () =>
      unwrap(
        api.POST("/api/v1/aws/accounts", {
          body: {
            account_id: accountId.trim(),
            name: name.trim() || null,
            role_arn: roleArn.trim(),
            external_id: externalId,
            regions: regionList,
            auto_register: autoRegister,
            prowler_enabled: prowler,
          },
        }),
      ),
    onSuccess: () => {
      setAccountId("");
      setName("");
      setRoleArn("");
      setExternalId("");
      setTouched(false);
      qc.invalidateQueries({ queryKey: ["aws"] });
    },
  });
  const serverError = create.error instanceof ApiError ? create.error : null;

  return (
    <Card title="AWS 계정 등록">
      <div className="mb-4">
        <SetupGuide externalId={externalId} />
      </div>
      <form
        noValidate
        className="grid gap-4 md:grid-cols-2"
        onSubmit={(e) => {
          e.preventDefault();
          setTouched(true);
          if (valid) create.mutate();
        }}
      >
        <Field label="계정 ID" htmlFor="aws-account-id" error={show("account_id")}>
          <Input id="aws-account-id" className="font-mono" placeholder="123456789012" value={accountId} onChange={(e) => setAccountId(e.target.value)} aria-invalid={!!show("account_id")} />
        </Field>
        <Field label="이름 (선택)" htmlFor="aws-name">
          <Input id="aws-name" placeholder="prod" value={name} maxLength={200} onChange={(e) => setName(e.target.value)} />
        </Field>
        <Field label="AssumeRole 역할 ARN" htmlFor="aws-role-arn" error={show("role_arn")}>
          <Input id="aws-role-arn" className="font-mono" placeholder="arn:aws:iam::123456789012:role/aws-asm-readonly" value={roleArn} onChange={(e) => setRoleArn(e.target.value)} aria-invalid={!!show("role_arn")} />
        </Field>
        <Field label="ExternalId" htmlFor="aws-external-id" error={show("external_id")} hint="역할 신뢰 정책의 sts:ExternalId와 같아야 합니다. 등록 후에는 화면에 다시 표시되지 않습니다.">
          <div className="flex gap-2">
            <Input id="aws-external-id" className="font-mono" autoComplete="off" value={externalId} onChange={(e) => setExternalId(e.target.value)} aria-invalid={!!show("external_id")} />
            <Button type="button" className="shrink-0 whitespace-nowrap" onClick={() => setExternalId(randomExternalId())}>
              생성
            </Button>
          </div>
        </Field>
        <Field label="대상 리전 (쉼표 구분)" htmlFor="aws-regions" error={show("regions")} hint="CloudFront, S3, Route53은 글로벌로 항상 수집합니다.">
          <Input id="aws-regions" className="font-mono" value={regions} onChange={(e) => setRegions(e.target.value)} aria-invalid={!!show("regions")} />
          <div className="mt-1.5 flex flex-wrap gap-1">
            {COMMON_REGIONS.filter((r) => !regionList.includes(r)).map((r) => (
              <button key={r} type="button" className="rounded-full border border-slate-700 px-2 py-0.5 text-xs text-slate-400 hover:text-slate-200" onClick={() => setRegions([...regionList, r].join(", "))}>
                + {r}
              </button>
            ))}
          </div>
        </Field>
        <div className="space-y-3 pt-6 text-sm text-slate-300">
          <label className="flex items-start gap-2">
            <input type="checkbox" className="mt-0.5 accent-sky-500" checked={autoRegister} onChange={(e) => setAutoRegister(e.target.checked)} />
            <span>
              전용 공인 IP 자동 등록
              <span className="block text-xs text-slate-500">EC2 공인 IP·EIP·NLB EIP만 /32 스코프와 대상으로 등록. IP가 사라지면 스코프를 해제합니다.</span>
            </span>
          </label>
          <label className="flex items-start gap-2">
            <input type="checkbox" className="mt-0.5 accent-sky-500" checked={prowler} onChange={(e) => setProwler(e.target.checked)} />
            <span>
              Prowler 점검 사용
              <span className="block text-xs text-slate-500">worker에서 Prowler를 실행해 FAIL 결과를 Findings(source=prowler)에 통합. 역할에 SecurityAudit 필요.</span>
            </span>
          </label>
        </div>
        <div className="md:col-span-2 flex items-center justify-end gap-3">
          {serverError && <InlineError error={serverError} />}
          <Button type="submit" variant="primary" busy={create.isPending}>
            등록
          </Button>
        </div>
      </form>
    </Card>
  );
}

// ── 작업 ──
function jobSummary(job: AwsJob): string {
  const s = job.stats as Record<string, unknown>;
  if (job.kind === "collect") {
    const res = (s.resources ?? {}) as Record<string, number>;
    const total = Object.values(res).reduce((a, b) => a + b, 0);
    const parts = [`리소스 ${total}`];
    if (typeof s.new_total === "number" && s.new_total) parts.push(`신규 ${s.new_total}`);
    if (typeof s.removed_total === "number" && s.removed_total) parts.push(`사라짐 ${s.removed_total}`);
    const ar = s.auto_register as { scope_added?: string[]; scope_removed?: string[] } | undefined;
    if (ar?.scope_added?.length) parts.push(`스코프 +${ar.scope_added.length}`);
    if (ar?.scope_removed?.length) parts.push(`스코프 -${ar.scope_removed.length}`);
    return parts.join(" · ");
  }
  if (typeof s.fail === "number") return `FAIL ${s.fail}${s.resolved ? ` · 해결 ${s.resolved}` : ""}`;
  return "";
}

function JobLine({ job, label }: { job: AwsJob | null | undefined; label: string }) {
  if (!job) return <p className="text-xs text-slate-500">{label}: 실행 이력 없음</p>;
  return (
    <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400" data-testid={`aws-last-${job.kind}`}>
      <span className="text-slate-500">{label}</span>
      <ScanStatusBadge status={job.status} />
      <span title={fmtDate(job.created_at)}>{fmtRelative(job.finished_at ?? job.started_at ?? job.created_at)}</span>
      {!ACTIVE.has(job.status) && <span className="text-slate-300">{jobSummary(job)}</span>}
      {job.error && <span className="max-w-md truncate text-amber-400" title={job.error}>{job.error}</span>}
    </div>
  );
}

function JobsModal({ account, onClose }: { account: AwsAccount; onClose: () => void }) {
  const [open, setOpen] = useState<AwsJob | null>(null);
  const q = useQuery({
    queryKey: ["aws", "jobs", account.id],
    queryFn: () => unwrap(api.GET("/api/v1/aws/jobs", { params: { query: { account_pk: account.id, limit: 50 } } })),
  });
  return (
    <Modal title={`작업 이력 · ${account.name ?? account.account_id}`} onClose={onClose} wide>
      <QueryView query={q} isEmpty={(d) => d.total === 0} empty={<EmptyState title="작업 이력이 없습니다" />}>
        {(d) => (
          <Table>
            <thead>
              <tr>
                <th className={th}>#</th>
                <th className={th}>종류</th>
                <th className={th}>상태</th>
                <th className={th}>요청</th>
                <th className={th}>소요</th>
                <th className={th}>결과</th>
              </tr>
            </thead>
            <tbody>
              {d.items.map((j) => (
                <tr key={j.id} className="cursor-pointer hover:bg-slate-800/40" onClick={() => setOpen(open?.id === j.id ? null : j)}>
                  <td className={`${td} tabular-nums text-slate-400`}>{j.id}</td>
                  <td className={td}>{j.kind === "collect" ? "수집" : "Prowler"}</td>
                  <td className={td}>
                    <ScanStatusBadge status={j.status} />
                  </td>
                  <td className={`${td} text-xs text-slate-400`}>
                    {fmtDate(j.created_at)}
                    <div>{j.trigger === "schedule" ? "정기" : j.requested_by}</div>
                  </td>
                  <td className={`${td} text-xs text-slate-400`}>{fmtDuration(j.started_at, j.finished_at)}</td>
                  <td className={`${td} text-xs`}>
                    {jobSummary(j)}
                    {j.error && <div className="text-amber-400">{j.error}</div>}
                  </td>
                </tr>
              ))}
            </tbody>
          </Table>
        )}
      </QueryView>
      {open && (
        <div className="mt-4">
          <p className="mb-1 text-xs font-medium text-slate-300">작업 #{open.id} 상세 (stats)</p>
          <JsonView value={open.stats} />
        </div>
      )}
    </Modal>
  );
}

// ── 계정 카드 ──
function ScheduleEditor({ account }: { account: AwsAccount }) {
  const qc = useQueryClient();
  const [cron, setCron] = useState(account.schedule_cron ?? "0 4 * * *");
  const save = useMutation({
    mutationFn: (enabled: boolean) =>
      unwrap(api.PUT("/api/v1/aws/accounts/{account_pk}/schedule", { params: { path: { account_pk: account.id } }, body: { enabled, cron: cron.trim() || null } })),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["aws"] }),
  });
  return (
    <div className="space-y-1">
      <div className="flex items-center gap-2">
        <Switch on={account.schedule_enabled} label={`${account.account_id} 정기 수집`} disabled={save.isPending} onChange={(v) => save.mutate(v)} />
        <Input aria-label="정기 수집 cron" className="w-36 py-1 font-mono text-xs" value={cron} onChange={(e) => setCron(e.target.value)} />
        {account.schedule_enabled && cron.trim() !== (account.schedule_cron ?? "") && (
          <Button size="sm" onClick={() => save.mutate(true)} busy={save.isPending}>
            적용
          </Button>
        )}
      </div>
      {account.schedule_enabled && account.next_run_at && (
        <p className="text-xs text-slate-500" title={fmtDate(account.next_run_at)}>
          다음 실행 {fmtRelative(account.next_run_at)}
          {account.prowler_enabled && " (Prowler 포함)"}
        </p>
      )}
      {save.error != null && <p className="text-xs text-rose-400">{errorMessage(save.error)}</p>}
    </div>
  );
}

function AccountCard({ account: a }: { account: AwsAccount }) {
  const qc = useQueryClient();
  const [showJobs, setShowJobs] = useState(false);
  const [verifyResult, setVerifyResult] = useState<{ ok: boolean; error?: string | null } | null>(null);
  const invalidate = () => qc.invalidateQueries({ queryKey: ["aws"] });
  const run = useMutation({
    mutationFn: (kind: "collect" | "prowler") =>
      unwrap(
        kind === "collect"
          ? api.POST("/api/v1/aws/accounts/{account_pk}/collect", { params: { path: { account_pk: a.id } } })
          : api.POST("/api/v1/aws/accounts/{account_pk}/prowler", { params: { path: { account_pk: a.id } } }),
      ),
    onSuccess: invalidate,
  });
  const verify = useMutation({
    mutationFn: () => unwrap(api.POST("/api/v1/aws/accounts/{account_pk}/verify", { params: { path: { account_pk: a.id } } })),
    onSuccess: (r) => {
      setVerifyResult(r);
      invalidate();
    },
    onError: (e) => setVerifyResult({ ok: false, error: errorMessage(e) }),
  });
  const patch = useMutation({
    mutationFn: (body: { auto_register?: boolean; prowler_enabled?: boolean }) =>
      unwrap(api.PATCH("/api/v1/aws/accounts/{account_pk}", { params: { path: { account_pk: a.id } }, body })),
    onSuccess: invalidate,
  });
  const del = useMutation({
    mutationFn: () => unwrap(api.DELETE("/api/v1/aws/accounts/{account_pk}", { params: { path: { account_pk: a.id } } })),
    onSuccess: invalidate,
  });
  const collecting = a.last_collect && ACTIVE.has(a.last_collect.status);
  const prowling = a.last_prowler && ACTIVE.has(a.last_prowler.status);
  const counts = Object.entries(a.resource_counts ?? {}).filter(([t]) => t !== "security_group");

  return (
    <section className="rounded-xl border border-slate-800 bg-slate-900/70" data-testid={`aws-account-${a.account_id}`}>
      <header className="flex flex-wrap items-start justify-between gap-3 border-b border-slate-800 px-4 py-3">
        <div>
          <div className="flex flex-wrap items-center gap-2">
            <h2 className="text-base font-semibold text-slate-50">{a.name ?? a.account_id}</h2>
            <span className="font-mono text-sm text-slate-400">{a.account_id}</span>
            {a.verified_at ? (
              <Badge className="bg-emerald-950 text-emerald-300" title={`확인 ${fmtDate(a.verified_at)}`}>
                연결 확인됨
              </Badge>
            ) : (
              <Badge className="bg-amber-950 text-amber-300">연결 미확인</Badge>
            )}
          </div>
          <p className="mt-1 break-all font-mono text-xs text-slate-500">
            {a.role_arn} · ExternalId {a.external_id_hint}
          </p>
          <div className="mt-1 flex flex-wrap gap-1">
            {a.regions.map((r) => (
              <span key={r} className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-xs text-slate-300">
                {r}
              </span>
            ))}
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button size="sm" busy={verify.isPending} onClick={() => { setVerifyResult(null); verify.mutate(); }}>
            연결 확인
          </Button>
          <Button size="sm" variant="primary" busy={run.isPending && run.variables === "collect"} disabled={!!collecting} onClick={() => run.mutate("collect")}>
            {collecting ? "수집 중…" : "지금 수집"}
          </Button>
          <Button size="sm" disabled={!a.prowler_enabled || !!prowling} title={a.prowler_enabled ? undefined : "Prowler 점검이 꺼져 있습니다"} busy={run.isPending && run.variables === "prowler"} onClick={() => run.mutate("prowler")}>
            {prowling ? "Prowler 실행 중…" : "Prowler 실행"}
          </Button>
          <Button size="sm" variant="ghost" onClick={() => setShowJobs(true)}>
            작업 이력
          </Button>
          <Button
            size="sm"
            variant="ghost"
            onClick={() => {
              if (confirm(`${a.account_id} 계정을 삭제할까요? 수집한 리소스와 Prowler 결과가 삭제되고, 자동 등록한 스코프가 해제됩니다.`)) del.mutate();
            }}
          >
            삭제
          </Button>
        </div>
      </header>
      <div className="grid gap-4 px-4 py-4 lg:grid-cols-[1fr_auto]">
        <div className="space-y-2">
          {verifyResult && (
            <p role="status" className={cx("text-sm", verifyResult.ok ? "text-emerald-300" : "text-rose-300")} data-testid="aws-verify-result">
              {verifyResult.ok ? "AssumeRole 성공: 계정 ID 일치" : `연결 실패: ${verifyResult.error}`}
            </p>
          )}
          <JobLine job={a.last_collect} label="최근 수집" />
          <JobLine job={a.last_prowler} label="최근 Prowler" />
          {counts.length > 0 && (
            <div className="flex flex-wrap gap-1.5 pt-1">
              {counts.map(([t, n]) => (
                <Link key={t} to={`/aws?account=${a.id}&type=${t}`} className="rounded-md border border-slate-800 px-2 py-1 text-xs text-slate-300 hover:border-slate-600">
                  {typeLabel(t)} <span className="tabular-nums text-slate-50">{n}</span>
                </Link>
              ))}
              <Link to={`/assets?aws_account_pk=${a.id}`} className="rounded-md px-2 py-1 text-xs text-sky-400 hover:underline">
                이 계정의 호스트 →
              </Link>
            </div>
          )}
          {[run.error, patch.error, del.error].map((e, i) => e != null && <InlineError key={i} error={e} />)}
        </div>
        <div className="space-y-3 text-sm text-slate-300">
          <label className="flex items-center gap-2">
            <Switch on={a.auto_register} label={`${a.account_id} 자동 등록`} disabled={patch.isPending} onChange={(v) => patch.mutate({ auto_register: v })} />
            전용 IP 자동 등록
          </label>
          <label className="flex items-center gap-2">
            <Switch on={a.prowler_enabled} label={`${a.account_id} Prowler`} disabled={patch.isPending} onChange={(v) => patch.mutate({ prowler_enabled: v })} />
            Prowler 점검
          </label>
          <ScheduleEditor account={a} />
        </div>
      </div>
      {showJobs && <JobsModal account={a} onClose={() => setShowJobs(false)} />}
    </section>
  );
}

function AccountList() {
  const q = useQuery({
    queryKey: ["aws", "accounts"],
    queryFn: () => unwrap(api.GET("/api/v1/aws/accounts")),
    refetchInterval: (query) =>
      query.state.data?.items.some((a) => [a.last_collect, a.last_prowler].some((j) => j && ACTIVE.has(j.status))) ? 3000 : false,
  });
  return (
    <QueryView query={q} isEmpty={(d) => d.total === 0} empty={<EmptyState title="등록된 AWS 계정이 없습니다">위에서 읽기 전용 역할을 만든 뒤 계정을 등록하세요.</EmptyState>}>
      {(d) => (
        <div className="space-y-4">
          {d.items.map((a) => (
            <AccountCard key={a.id} account={a} />
          ))}
        </div>
      )}
    </QueryView>
  );
}

// ── 리소스 ──
function ResourceList() {
  const [params, setParams] = useSearchParams();
  const offset = Number(params.get("offset") ?? 0);
  const limit = 50;
  const accounts = useQuery({ queryKey: ["aws", "accounts"], queryFn: () => unwrap(api.GET("/api/v1/aws/accounts")) });
  const query = {
    account_pk: params.get("account") ? Number(params.get("account")) : undefined,
    resource_type: params.get("type") ? [params.get("type") as string] : undefined,
    region: params.get("region") ?? undefined,
    public: params.get("public") === "1" ? true : undefined,
    q: params.get("q") ?? undefined,
    limit,
    offset,
  };
  const q = useQuery({ queryKey: ["aws", "resources", query], queryFn: () => unwrap(api.GET("/api/v1/aws/resources", { params: { query } })) });
  const [text, setText] = useState(params.get("q") ?? "");
  const set = (k: string, v: string | null) => {
    const next = new URLSearchParams(params);
    if (v) next.set(k, v);
    else next.delete(k);
    next.delete("offset");
    setParams(next);
  };
  const regions = [...new Set((accounts.data?.items ?? []).flatMap((a) => a.regions)), "global"];
  return (
    <Card title="수집된 리소스" actions={q.data && <span className="text-xs text-slate-500">{q.data.total}개</span>}>
      <form
        className="mb-4 flex flex-wrap items-center gap-3"
        onSubmit={(e) => {
          e.preventDefault();
          set("q", text.trim() || null);
        }}
      >
        <Select aria-label="계정" className="w-44" value={params.get("account") ?? ""} onChange={(e) => set("account", e.target.value || null)}>
          <option value="">전체 계정</option>
          {accounts.data?.items.map((a) => (
            <option key={a.id} value={a.id}>
              {a.name ? `${a.name} (${a.account_id})` : a.account_id}
            </option>
          ))}
        </Select>
        <Select aria-label="리소스 유형" className="w-44" value={params.get("type") ?? ""} onChange={(e) => set("type", e.target.value || null)}>
          <option value="">전체 유형</option>
          {Object.entries(RESOURCE_TYPE_LABEL).map(([k, v]) => (
            <option key={k} value={k}>
              {v}
            </option>
          ))}
        </Select>
        <Select aria-label="리전" className="w-40" value={params.get("region") ?? ""} onChange={(e) => set("region", e.target.value || null)}>
          <option value="">전체 리전</option>
          {regions.map((r) => (
            <option key={r} value={r}>
              {r}
            </option>
          ))}
        </Select>
        <label className="flex items-center gap-2 text-sm text-slate-300">
          <input type="checkbox" className="accent-sky-500" checked={params.get("public") === "1"} onChange={(e) => set("public", e.target.checked ? "1" : null)} />
          퍼블릭만
        </label>
        <div className="w-56">
          <Input aria-label="이름·ARN 검색" placeholder="이름 또는 ARN" value={text} onChange={(e) => setText(e.target.value)} />
        </div>
        <Button type="submit">검색</Button>
      </form>
      <QueryView query={q} isEmpty={(d) => d.total === 0} empty={<EmptyState title="리소스가 없습니다">계정을 등록하고 "지금 수집"을 실행하세요.</EmptyState>}>
        {(d) => (
          <>
            <Table>
              <thead>
                <tr>
                  <th className={th}>유형</th>
                  <th className={th}>이름 / ARN</th>
                  <th className={th}>계정 · 리전</th>
                  <th className={th}>공인 IP</th>
                  <th className={th}>Security Group</th>
                  <th className={th}>태그</th>
                  <th className={th}>마지막 확인</th>
                </tr>
              </thead>
              <tbody>
                {d.items.map((r) => (
                  <tr key={r.id} data-testid={`aws-resource-${r.resource_type}`}>
                    <td className={td}>
                      <div className="flex flex-col items-start gap-1">
                        <Badge className="bg-amber-950/70 text-amber-200 border border-amber-900/70">{typeLabel(r.resource_type)}</Badge>
                        {r.public && <Badge className="bg-rose-950/60 text-rose-200">public</Badge>}
                      </div>
                    </td>
                    <td className={`${td} max-w-sm`}>
                      <div className="truncate" title={r.name ?? undefined}>{r.name ?? <span className="text-slate-500">—</span>}</div>
                      <div className="truncate font-mono text-[11px] text-slate-500" title={r.arn}>
                        {r.arn}
                      </div>
                    </td>
                    <td className={`${td} font-mono text-xs text-slate-400`}>
                      {r.account_id}
                      <div>{r.region}</div>
                    </td>
                    <td className={td}>
                      {r.ips.length === 0 ? (
                        <span className="text-slate-600">—</span>
                      ) : (
                        <ul className="space-y-1">
                          {r.ips.map((ip) => (
                            <li key={ip.ip} className="flex items-center gap-1.5">
                              <Link to={`/assets?ip=${encodeURIComponent(ip.ip)}`} className="font-mono text-xs text-sky-300 hover:underline">
                                {ip.ip}
                              </Link>
                              <IpKindBadge kind={ip.kind} />
                            </li>
                          ))}
                        </ul>
                      )}
                    </td>
                    <td className={`${td} font-mono text-xs text-slate-400`}>{r.security_groups.join(", ") || "—"}</td>
                    <td className={td}>
                      <TagList tags={r.tags} />
                    </td>
                    <td className={`${td} text-xs text-slate-400`}>{fmtRelative(r.last_seen)}</td>
                  </tr>
                ))}
              </tbody>
            </Table>
            <Pagination
              total={d.total}
              limit={limit}
              offset={offset}
              onChange={(o) => {
                const next = new URLSearchParams(params);
                next.set("offset", String(o));
                setParams(next);
              }}
            />
          </>
        )}
      </QueryView>
    </Card>
  );
}

export default function Aws() {
  return (
    <>
      <PageHeader
        title="AWS"
        description="AWS 계정의 공개 자산을 읽기 전용 역할로 수집해 스캔 결과와 연결합니다. 자격 증명은 worker에만 있고, 임시 자격 증명은 저장하지 않습니다."
      />
      <div className="space-y-6">
        <AccountForm />
        <AccountList />
        <ResourceList />
      </div>
    </>
  );
}
