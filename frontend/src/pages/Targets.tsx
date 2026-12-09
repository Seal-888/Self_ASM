import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useMemo, useState } from "react";
import { api, ApiError, errorMessage, unwrap } from "../api/client";
import { useScanSettings, useScopeRules } from "../api/hooks";
import type { Profile, Scan, Target } from "../api/types";
import { Button, Card, EmptyState, Field, InlineError, Input, Modal, PageHeader, Pagination, QueryView, ScanStatusBadge, Select, Table, cx, td, th } from "../components/ui";
import { fmtDate, fmtRelative } from "../lib/format";
import { addressCount, checkTarget } from "../lib/target";
import { useAuth } from "../auth";
import { Link, navigate } from "../router";

const PROFILES: { value: Profile; label: string; hint: string }[] = [
  { value: "quick", label: "quick", hint: "주요 포트, 취약점 템플릿 없음 (빠름)" },
  { value: "standard", label: "standard", hint: "상위 1000 포트 + nuclei (기본)" },
  { value: "deep", label: "deep", hint: "전체 65535 포트 + nuclei (느림)" },
];

function TargetForm() {
  const qc = useQueryClient();
  const settings = useScanSettings();
  const scope = useScopeRules();
  const [value, setValue] = useState("");
  const [label, setLabel] = useState("");
  const [tags, setTags] = useState("");
  const [touched, setTouched] = useState(false);
  const [serverError, setServerError] = useState<ApiError | null>(null);

  const check = useMemo(() => checkTarget(value, settings.data?.policy), [value, settings.data]);
  const tagList = tags.split(/[,\s]+/).filter(Boolean);
  const badTag = tagList.find((t) => !/^[A-Za-z0-9_.:-]{1,64}$/.test(t));
  const clientError = touched && !check.ok ? check.message : null;

  const create = useMutation({
    mutationFn: () => unwrap(api.POST("/api/v1/targets", { body: { value: value.trim(), label: label.trim() || null, tags: tagList } })),
    onSuccess: () => {
      setValue("");
      setLabel("");
      setTags("");
      setTouched(false);
      setServerError(null);
      qc.invalidateQueries({ queryKey: ["targets"] });
    },
    onError: (e) => setServerError(e instanceof ApiError ? e : new ApiError(0, "error", errorMessage(e))),
  });

  const noAllow = scope.isSuccess && !scope.data.some((r) => r.type === "allow");

  return (
    <Card title="대상 등록">
      {noAllow && (
        <p className="mb-4 rounded-md border border-amber-900/70 bg-amber-950/40 px-3 py-2 text-sm text-amber-200">
          허용 스코프가 비어 있어 어떤 대상도 등록할 수 없습니다. <Link className="underline" to="/settings">Settings → 스코프</Link>에서 허용 대역을 먼저 추가하세요.
        </p>
      )}
      <form
        className="grid gap-4 md:grid-cols-[2fr_2fr_2fr_auto] md:items-start"
        noValidate
        onSubmit={(e) => {
          e.preventDefault();
          setTouched(true);
          setServerError(null);
          if (check.ok && !badTag) create.mutate();
        }}
      >
        <Field
          label="IP 또는 CIDR"
          htmlFor="target-value"
          error={clientError ?? serverError?.fields.value ?? null}
          hint={check.ok ? `${addressCount(check.net)}개 주소 · IPv${check.net.version}` : `예: 203.0.113.10, 203.0.113.0/28 (최대 /${settings.data?.policy.max_ipv4_prefix ?? "?"})`}
        >
          <Input
            id="target-value"
            name="value"
            placeholder="203.0.113.0/28"
            className="font-mono"
            value={value}
            aria-invalid={!!clientError}
            aria-describedby="target-value-error"
            onChange={(e) => {
              setValue(e.target.value);
              setServerError(null);
            }}
            onBlur={() => value && setTouched(true)}
          />
        </Field>
        <Field label="라벨 (선택)" htmlFor="target-label">
          <Input id="target-label" name="label" placeholder="prod-web" value={label} maxLength={200} onChange={(e) => setLabel(e.target.value)} />
        </Field>
        <Field label="태그 (선택, 쉼표 구분)" htmlFor="target-tags" error={badTag ? `허용되지 않는 태그: ${badTag}` : null}>
          <Input id="target-tags" name="tags" placeholder="prod, web" value={tags} onChange={(e) => setTags(e.target.value)} />
        </Field>
        <div className="md:pt-[22px]">
          <Button type="submit" variant="primary" busy={create.isPending} className="w-full md:w-auto">
            등록
          </Button>
        </div>
      </form>
      {serverError && serverError.code !== "validation_error" && (
        <div className="mt-4" data-testid="target-server-error">
          <InlineError error={serverError} />
          <p className="mt-1 text-xs text-slate-500">서버 코드: {serverError.code}</p>
        </div>
      )}
    </Card>
  );
}

function ScanLauncher({ target, lastScan }: { target: Target; lastScan?: Scan }) {
  const { can } = useAuth();
  const qc = useQueryClient();
  const [profile, setProfile] = useState<Profile>("quick");
  const [error, setError] = useState<unknown>(null);
  const start = useMutation({
    mutationFn: () => unwrap(api.POST("/api/v1/scans", { body: { target_id: target.id, profile } })),
    onSuccess: (scan) => {
      qc.invalidateQueries({ queryKey: ["scans"] });
      navigate(`/scans/${scan.id}`);
    },
    onError: setError,
  });
  const active = lastScan && !["succeeded", "partial", "failed", "cancelled"].includes(lastScan.status);
  return (
    <div className="space-y-1">
      <div className="flex items-center gap-2">
        <Select aria-label={`${target.value} 스캔 프로파일`} className="w-32 py-1.5" value={profile} onChange={(e) => setProfile(e.target.value as Profile)}>
          {PROFILES.map((p) => (
            <option key={p.value} value={p.value} title={p.hint}>
              {p.label}
            </option>
          ))}
        </Select>
        <Button size="sm" variant="primary" busy={start.isPending} disabled={!!active || !can("operator")}
          title={!can("operator") ? "스캔 실행은 운영자 이상만 할 수 있습니다" : active ? "진행 중인 스캔이 있습니다" : undefined} onClick={() => { setError(null); start.mutate(); }}>
          스캔 실행
        </Button>
      </div>
      {error != null && <p className="max-w-xs text-xs text-rose-400">{errorMessage(error)}</p>}
    </div>
  );
}

const CRON_PRESETS = [
  { cron: "0 3 * * *", label: "매일 03:00" },
  { cron: "0 9 * * 1-5", label: "평일 09:00" },
  { cron: "0 3 * * 1", label: "매주 월 03:00" },
  { cron: "0 */6 * * *", label: "6시간마다" },
  { cron: "0 3 1 * *", label: "매월 1일 03:00" },
];

function useDebounced<T>(value: T, ms = 400): T {
  const [v, setV] = useState(value);
  useEffect(() => {
    const t = setTimeout(() => setV(value), ms);
    return () => clearTimeout(t);
  }, [value, ms]);
  return v;
}

function ScheduleModal({ target, onClose }: { target: Target; onClose: () => void }) {
  const qc = useQueryClient();
  const [cron, setCron] = useState(target.schedule_cron ?? "0 3 * * *");
  const [profile, setProfile] = useState<Profile>((target.schedule_profile as Profile) ?? "standard");
  const [enabled, setEnabled] = useState(target.schedule_enabled || !target.schedule_cron);
  const expr = useDebounced(cron.trim());
  const preview = useQuery({
    queryKey: ["schedule-preview", expr],
    queryFn: () => unwrap(api.GET("/api/v1/schedule/preview", { params: { query: { cron: expr, count: 5 } } })),
    enabled: expr.length > 0,
    retry: false,
  });
  const save = useMutation({
    mutationFn: () =>
      unwrap(api.PUT("/api/v1/targets/{target_id}/schedule", { params: { path: { target_id: target.id } }, body: { enabled, cron: cron.trim() || null, profile } })),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["targets"] });
      onClose();
    },
  });
  return (
    <Modal
      title={`정기 스캔 · ${target.value}`}
      onClose={onClose}
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            취소
          </Button>
          <Button variant="primary" busy={save.isPending} disabled={enabled && !preview.isSuccess} onClick={() => save.mutate()}>
            저장
          </Button>
        </>
      }
    >
      <div className="space-y-4">
        <label className="flex cursor-pointer items-center gap-2 text-sm text-slate-200">
          <input type="checkbox" className="accent-sky-500" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />
          정기 스캔 사용
        </label>
        <Field
          label="cron (분 시 일 월 요일)"
          htmlFor="schedule-cron"
          error={preview.isError ? errorMessage(preview.error) : null}
          hint={preview.data ? `서버 시간대 ${preview.data.timezone} 기준 · 최소 1시간 간격` : "예: 0 3 * * * (매일 03:00). 요일 0=일요일"}
        >
          <Input id="schedule-cron" className="font-mono" value={cron} aria-invalid={preview.isError} onChange={(e) => setCron(e.target.value)} />
        </Field>
        <div className="flex flex-wrap gap-1.5">
          {CRON_PRESETS.map((p) => (
            <button
              key={p.cron}
              type="button"
              onClick={() => setCron(p.cron)}
              className={cx(
                "rounded-full border px-2.5 py-1 text-xs",
                cron.trim() === p.cron ? "border-sky-500 bg-sky-950/50 text-sky-100" : "border-slate-700 text-slate-400 hover:border-slate-500 hover:text-slate-200",
              )}
            >
              {p.label}
            </button>
          ))}
        </div>
        <Field label="프로파일" htmlFor="schedule-profile">
          <Select id="schedule-profile" value={profile} onChange={(e) => setProfile(e.target.value as Profile)}>
            {PROFILES.map((p) => (
              <option key={p.value} value={p.value}>
                {p.label} — {p.hint}
              </option>
            ))}
          </Select>
        </Field>
        {preview.data && (
          <div>
            <p className="mb-1 text-xs font-medium text-slate-300">다음 실행 (브라우저 시간)</p>
            <ul className="space-y-0.5 font-mono text-sm text-slate-300" data-testid="schedule-preview">
              {preview.data.next_runs.map((r) => (
                <li key={r}>{fmtDate(r)}</li>
              ))}
            </ul>
          </div>
        )}
        <InlineError error={save.error} />
      </div>
    </Modal>
  );
}

function ScheduleCell({ target, onEdit }: { target: Target; onEdit: () => void }) {
  const qc = useQueryClient();
  const admin = useAuth().can("admin");
  const toggle = useMutation({
    mutationFn: (enabled: boolean) =>
      unwrap(
        api.PUT("/api/v1/targets/{target_id}/schedule", {
          params: { path: { target_id: target.id } },
          body: { enabled, cron: target.schedule_cron, profile: target.schedule_profile as Profile },
        }),
      ),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["targets"] }),
  });
  const on = target.schedule_enabled;
  return (
    <div className="space-y-1" data-testid={`schedule-${target.value}`}>
      <div className="flex items-center gap-2">
        <button
          type="button"
          role="switch"
          aria-checked={on}
          aria-label={`${target.value} 정기 스캔`}
          disabled={toggle.isPending || !admin}
          title={admin ? undefined : "정기 스캔 변경은 관리자만 할 수 있습니다"}
          onClick={() => (target.schedule_cron ? toggle.mutate(!on) : onEdit())}
          className={cx("relative h-5 w-9 shrink-0 rounded-full transition-colors disabled:opacity-50", on ? "bg-sky-600" : "bg-slate-700")}
        >
          <span className={cx("absolute top-0.5 h-4 w-4 rounded-full bg-white transition-all", on ? "left-[18px]" : "left-0.5")} />
        </button>
        {admin ? (
          <button type="button" className="font-mono text-xs text-slate-300 hover:text-sky-300 hover:underline" onClick={onEdit}>
            {target.schedule_cron ?? "설정"}
          </button>
        ) : (
          <span className="font-mono text-xs text-slate-400">{target.schedule_cron ?? "—"}</span>
        )}
        {target.schedule_cron && <span className="text-xs text-slate-500">{target.schedule_profile}</span>}
      </div>
      {on && target.next_run_at && <p className="text-xs text-slate-500" title={fmtDate(target.next_run_at)}>다음 실행 {fmtRelative(target.next_run_at)}</p>}
      {target.last_schedule_error && <p className="max-w-xs text-xs text-amber-400">건너뜀: {target.last_schedule_error}</p>}
      {toggle.error != null && <p className="max-w-xs text-xs text-rose-400">{errorMessage(toggle.error)}</p>}
    </div>
  );
}

function TargetList() {
  const qc = useQueryClient();
  const admin = useAuth().can("admin");
  const [offset, setOffset] = useState(0);
  const limit = 50;
  const targets = useQuery({ queryKey: ["targets", offset], queryFn: () => unwrap(api.GET("/api/v1/targets", { params: { query: { limit, offset } } })) });
  const scans = useQuery({
    queryKey: ["scans", "recent"],
    queryFn: () => unwrap(api.GET("/api/v1/scans", { params: { query: { limit: 200 } } })),
    refetchInterval: (q) => (q.state.data?.items.some((s) => !["succeeded", "partial", "failed", "cancelled"].includes(s.status)) ? 3000 : false),
  });
  const lastScan = new Map<number, Scan>();
  for (const s of scans.data?.items ?? []) if (!lastScan.has(s.target_id)) lastScan.set(s.target_id, s);

  const [editing, setEditing] = useState<Target | null>(null);
  const del = useMutation({
    mutationFn: (id: number) => unwrap(api.DELETE("/api/v1/targets/{target_id}", { params: { path: { target_id: id } } })),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["targets"] }),
  });

  return (
    <Card title="등록된 대상">
      {del.error && <div className="mb-3"><InlineError error={del.error} /></div>}
      <QueryView query={targets} isEmpty={(d) => d.total === 0} empty={<EmptyState title="등록된 대상이 없습니다">위 폼에 IP 또는 CIDR을 입력해 첫 대상을 등록하세요.</EmptyState>}>
        {(d) => (
          <>
            <Table>
              <thead>
                <tr>
                  <th className={th}>대상</th>
                  <th className={th}>라벨 / 태그</th>
                  <th className={th}>최근 스캔</th>
                  <th className={th}>정기 스캔</th>
                  <th className={th}>스캔</th>
                  <th className={th} />
                </tr>
              </thead>
              <tbody>
                {d.items.map((t) => {
                  const ls = lastScan.get(t.id);
                  return (
                    <tr key={t.id} data-testid={`target-row-${t.value}`}>
                      <td className={`${td} font-mono`}>
                        <Link className="text-sky-300 hover:underline" to={`/assets?cidr=${encodeURIComponent(t.value)}`} title="이 대상의 자산 보기">
                          {t.value}
                        </Link>
                      </td>
                      <td className={td}>
                        <div className="text-slate-200">{t.label ?? <span className="text-slate-500">—</span>}</div>
                        {t.tags.length > 0 && (
                          <div className="mt-1 flex flex-wrap gap-1">
                            {t.tags.map((tag) => (
                              <span key={tag} className="rounded bg-slate-800 px-1.5 py-0.5 text-xs text-slate-400">
                                {tag}
                              </span>
                            ))}
                          </div>
                        )}
                      </td>
                      <td className={td}>
                        {ls ? (
                          <Link to={`/scans/${ls.id}`} className="inline-flex items-center gap-2 hover:underline">
                            <ScanStatusBadge status={ls.status} />
                            <span className="text-xs text-slate-500">
                              #{ls.id} {ls.profile} · {fmtRelative(ls.created_at)}
                            </span>
                          </Link>
                        ) : (
                          <span className="text-xs text-slate-500">스캔 이력 없음</span>
                        )}
                      </td>
                      <td className={td}>
                        <ScheduleCell target={t} onEdit={() => setEditing(t)} />
                      </td>
                      <td className={td}>
                        <ScanLauncher target={t} lastScan={ls} />
                      </td>
                      <td className={`${td} text-right`}>
                        {admin && (
                          <Button
                            size="sm"
                            variant="ghost"
                            onClick={() => {
                              if (confirm(`${t.value} 대상을 삭제할까요? 스캔 이력도 함께 삭제됩니다.`)) del.mutate(t.id);
                            }}
                          >
                            삭제
                          </Button>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </Table>
            <Pagination total={d.total} limit={limit} offset={offset} onChange={setOffset} />
            {editing && <ScheduleModal key={editing.id} target={editing} onClose={() => setEditing(null)} />}
          </>
        )}
      </QueryView>
    </Card>
  );
}

export default function Targets() {
  const { can } = useAuth();
  return (
    <>
      <PageHeader
        title="Targets"
        description={
          can("admin")
            ? "스캔 대상 IP/CIDR. 등록 시 스코프(allowlist/denylist)와 범위 정책으로 검사합니다."
            : "소속 팀의 스코프 안에 있는 대상만 보입니다. 대상 등록·삭제와 정기 스캔 설정은 관리자가 합니다."
        }
      />
      <div className="space-y-6">
        {can("admin") && <TargetForm />}
        <TargetList />
      </div>
    </>
  );
}
