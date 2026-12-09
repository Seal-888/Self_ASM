import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useAuth } from "../auth";
import { useEffect, useState } from "react";
import { api, ApiError, unwrap } from "../api/client";
import { useScanSettings, useScopeRules } from "../api/hooks";
import type { ScanRates, ScopeRule } from "../api/types";
import { Badge, Button, Card, EmptyState, Field, InlineError, Input, PageHeader, QueryView, Select, Table, td, th } from "../components/ui";
import { fmtDate } from "../lib/format";
import { parseNet } from "../lib/target";

function useTeamNames(enabled: boolean) {
  return useQuery({ queryKey: ["teams"], queryFn: () => unwrap(api.GET("/api/v1/teams")), enabled, staleTime: 60_000 });
}

function ScopeForm() {
  const qc = useQueryClient();
  const teams = useTeamNames(true);
  const [owner, setOwner] = useState("");
  const [cidr, setCidr] = useState("");
  const [type, setType] = useState<"allow" | "deny">("allow");
  const [description, setDescription] = useState("");
  const [touched, setTouched] = useState(false);
  const check = parseNet(cidr);
  const clientError = touched && !check.ok ? check.message : null;
  const create = useMutation({
    mutationFn: () => unwrap(api.POST("/api/v1/scope", { body: { cidr: cidr.trim(), type, description: description.trim() || null, owner_team_id: owner ? Number(owner) : null } })),
    onSuccess: () => {
      setCidr("");
      setDescription("");
      setTouched(false);
      qc.invalidateQueries({ queryKey: ["scope"] });
    },
  });
  const serverError = create.error as ApiError | null;
  return (
    <form
      className="grid gap-4 md:grid-cols-[2fr_1fr_1.5fr_3fr_auto] md:items-start"
      noValidate
      onSubmit={(e) => {
        e.preventDefault();
        setTouched(true);
        if (check.ok) create.mutate();
      }}
    >
      <Field label="CIDR" htmlFor="scope-cidr" error={clientError} hint="예: 203.0.113.0/24">
        <Input
          id="scope-cidr"
          name="cidr"
          className="font-mono"
          placeholder="203.0.113.0/24"
          value={cidr}
          aria-invalid={!!clientError}
          onChange={(e) => {
            setCidr(e.target.value);
            create.reset();
          }}
          onBlur={() => cidr && setTouched(true)}
        />
      </Field>
      <Field label="유형" htmlFor="scope-type">
        <Select id="scope-type" name="type" value={type} onChange={(e) => setType(e.target.value as "allow" | "deny")}>
          <option value="allow">allow (허용)</option>
          <option value="deny">deny (제외)</option>
        </Select>
      </Field>
      <Field label="소유 팀" htmlFor="scope-owner" hint="팀 규칙은 그 팀 사용자의 가시 범위">
        <Select id="scope-owner" name="owner" value={owner} onChange={(e) => setOwner(e.target.value)}>
          <option value="">전역 (관리자만 봄)</option>
          {(teams.data ?? []).map((t) => (
            <option key={t.id} value={t.id}>
              {t.name}
            </option>
          ))}
        </Select>
      </Field>
      <Field label="설명 (선택)" htmlFor="scope-desc">
        <Input id="scope-desc" name="description" maxLength={500} placeholder="소유 확인된 프로덕션 EIP 대역" value={description} onChange={(e) => setDescription(e.target.value)} />
      </Field>
      <div className="md:pt-[22px]">
        <Button type="submit" variant="primary" busy={create.isPending}>
          추가
        </Button>
      </div>
      {serverError && (
        <div className="md:col-span-5" data-testid="scope-server-error">
          <InlineError error={serverError} />
        </div>
      )}
    </form>
  );
}

function ScopeTable({ rules }: { rules: ScopeRule[] }) {
  const qc = useQueryClient();
  const { can, principal } = useAuth();
  const admin = can("admin");
  const teams = useTeamNames(admin);
  const teamName = new Map<number, string>([...(principal?.teams ?? []), ...(teams.data ?? [])].map((t) => [t.id, t.name]));
  const del = useMutation({
    mutationFn: (id: number) => unwrap(api.DELETE("/api/v1/scope/{rule_id}", { params: { path: { rule_id: id } } })),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["scope"] }),
  });
  return (
    <>
      {del.error && (
        <div className="mb-3">
          <InlineError error={del.error} />
        </div>
      )}
      <Table>
        <thead>
          <tr>
            <th className={th}>유형</th>
            <th className={th}>CIDR</th>
            <th className={th}>소유</th>
            <th className={th}>설명</th>
            <th className={th}>등록</th>
            <th className={th} />
          </tr>
        </thead>
        <tbody>
          {rules.map((r) => (
            <tr key={r.id} data-testid={`scope-row-${r.cidr}`}>
              <td className={td}>
                <Badge className={r.type === "allow" ? "bg-emerald-950 text-emerald-300" : "bg-rose-950 text-rose-300"}>{r.type}</Badge>
              </td>
              <td className={`${td} font-mono`}>{r.cidr}</td>
              <td className={td}>
                {r.owner_team_id != null ? (
                  teamName.get(r.owner_team_id) ?? `팀 #${r.owner_team_id}`
                ) : r.managed_by?.startsWith("aws:") ? (
                  <span className="text-slate-400">AWS 자동 등록</span>
                ) : (
                  <span className="text-slate-500">전역</span>
                )}
              </td>
              <td className={td}>{r.description ?? <span className="text-slate-500">—</span>}</td>
              <td className={`${td} text-slate-400`}>
                {fmtDate(r.created_at)} · {r.created_by ?? "—"}
              </td>
              <td className={`${td} text-right`}>
                {admin && (
                  <Button
                    size="sm"
                    variant="ghost"
                    busy={del.isPending && del.variables === r.id}
                    onClick={() => {
                      if (confirm(`${r.type} ${r.cidr} 규칙을 삭제할까요?`)) del.mutate(r.id);
                    }}
                  >
                    삭제
                  </Button>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </Table>
    </>
  );
}

function ScopeSection() {
  const q = useScopeRules();
  const admin = useAuth().can("admin");
  return (
    <Card title="스코프 (allowlist / denylist)">
      <p className="mb-4 text-sm text-slate-400">
        스캔 대상은 allow 대역 안에 있어야 하고 deny 대역과 겹치면 안 됩니다. 등록 시(API)와 스캔 실행 시(워커) 두 번 검사합니다. 소유 또는 허가가 확인된 대역만
        넣으세요.
      </p>
      {admin ? (
        <div className="mb-6">
          <ScopeForm />
        </div>
      ) : (
        <p className="mb-4 text-sm text-slate-400">아래는 소속 팀의 규칙입니다. 이 범위 안의 대상·자산만 보입니다. 규칙 변경은 관리자가 합니다.</p>
      )}
      <QueryView
        query={q}
        isEmpty={(d) => d.length === 0}
        empty={<EmptyState title="스코프 규칙이 없습니다">allow 규칙이 하나도 없으면 어떤 대상도 등록·스캔할 수 없습니다.</EmptyState>}
      >
        {(rules) => <ScopeTable rules={rules} />}
      </QueryView>
    </Card>
  );
}

const RATE_FIELDS: (keyof ScanRates)[] = ["naabu_rate", "naabu_concurrency", "nuclei_rate_limit", "nuclei_concurrency"];

function RatesSection() {
  const qc = useQueryClient();
  const admin = useAuth().can("admin");
  const q = useScanSettings();
  const [form, setForm] = useState<Record<string, string>>({});
  useEffect(() => {
    if (q.data) setForm(Object.fromEntries(RATE_FIELDS.map((k) => [k, String(q.data.effective[k])])));
  }, [q.data]);
  const onSaved = (data: unknown) => qc.setQueryData(["settings", "scan"], data);
  const save = useMutation({
    mutationFn: () => unwrap(api.PUT("/api/v1/settings/scan", { body: Object.fromEntries(RATE_FIELDS.map((k) => [k, Number(form[k])])) as ScanRates })),
    onSuccess: onSaved,
  });
  const reset = useMutation({ mutationFn: () => unwrap(api.DELETE("/api/v1/settings/scan")), onSuccess: onSaved });

  return (
    <Card title="스캔 속도 기본값">
      <QueryView query={q}>
        {(s) => {
          const errors = Object.fromEntries(
            RATE_FIELDS.map((k) => {
              const v = Number(form[k]);
              const lim = s.limits[k];
              return [k, form[k] === undefined || (Number.isInteger(v) && v >= lim.min && v <= lim.max) ? null : `${lim.min}~${lim.max} 사이 정수`];
            }),
          );
          const invalid = Object.values(errors).some(Boolean);
          const serverFields = (save.error as ApiError | null)?.fields ?? {};
          return (
            <form
              className="space-y-5"
              noValidate
              onSubmit={(e) => {
                e.preventDefault();
                if (!invalid) save.mutate();
              }}
            >
              <p className="text-sm text-slate-400">
                다음에 시작하는 스캔부터 적용됩니다. 값은 코드에 정한 상한을 넘을 수 없습니다. 저장하지 않으면 .env 값을 씁니다.
                {s.overridden && s.updated_at && (
                  <span className="ml-1 text-slate-500">
                    (마지막 변경: {fmtDate(s.updated_at)} · {s.updated_by})
                  </span>
                )}
              </p>
              <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
                {RATE_FIELDS.map((k) => (
                  <Field key={k} label={s.limits[k].description} htmlFor={`rate-${k}`} error={errors[k] ?? serverFields[k] ?? null} hint={`기본 ${s.defaults[k]} · 허용 ${s.limits[k].min}~${s.limits[k].max}`}>
                    <Input
                      id={`rate-${k}`}
                      name={k}
                      type="number"
                      inputMode="numeric"
                      min={s.limits[k].min}
                      max={s.limits[k].max}
                      value={form[k] ?? ""}
                      aria-invalid={!!errors[k]}
                      disabled={!admin}
                      onChange={(e) => setForm((f) => ({ ...f, [k]: e.target.value }))}
                    />
                  </Field>
                ))}
              </div>
              {save.error && !Object.keys(serverFields).length ? <InlineError error={save.error} /> : null}
              {reset.error ? <InlineError error={reset.error} /> : null}
              <div className={admin ? "flex items-center gap-2" : "hidden"}>
                <Button type="submit" variant="primary" busy={save.isPending} disabled={invalid}>
                  저장
                </Button>
                <Button type="button" variant="ghost" busy={reset.isPending} disabled={!s.overridden} onClick={() => reset.mutate()}>
                  .env 기본값으로 되돌리기
                </Button>
                {save.isSuccess && !save.isPending && <span className="text-xs text-emerald-400">저장했습니다</span>}
              </div>

              <div className="rounded-lg border border-slate-800 p-4">
                <h3 className="mb-2 text-xs font-medium text-slate-300">정책 (.env에서만 변경, 읽기 전용)</h3>
                <dl className="grid grid-cols-[auto_1fr] gap-x-6 gap-y-1.5 text-sm">
                  <dt className="text-slate-500">대상 최대 범위</dt>
                  <dd>
                    IPv4 /{s.policy.max_ipv4_prefix} · IPv6 /{s.policy.max_ipv6_prefix}
                  </dd>
                  <dt className="text-slate-500">사설/예약 대역 스캔</dt>
                  <dd>{s.policy.allow_private ? <Badge className="bg-amber-950 text-amber-300">허용 (랩 전용)</Badge> : "차단"}</dd>
                  <dt className="text-slate-500">nuclei 제외 태그</dt>
                  <dd className="flex flex-wrap gap-1">
                    {s.policy.nuclei_exclude_tags.map((t) => (
                      <Badge key={t}>{t}</Badge>
                    ))}
                  </dd>
                  <dt className="text-slate-500">포트 스캔 방식</dt>
                  <dd>{s.policy.naabu_scan_type === "s" ? "SYN" : "TCP connect"}</dd>
                </dl>
              </div>
            </form>
          );
        }}
      </QueryView>
    </Card>
  );
}

export default function Settings() {
  return (
    <>
      <PageHeader title="Settings" description="스캔 범위와 속도 정책" />
      <div className="space-y-6">
        <ScopeSection />
        <RatesSection />
      </div>
    </>
  );
}
