import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { api, unwrap } from "../api/client";
import type { Change } from "../api/types";
import { Badge, Button, Card, Chip, EmptyState, Input, PageHeader, Pagination, QueryView, Select, SeverityBadge, cx } from "../components/ui";
import { CHANGE_LABEL, CHANGE_TONE, CHANGE_TYPES, changeDetail, describeChange, isBaseline } from "../lib/changes";
import { fmtDate } from "../lib/format";
import { SEVERITIES, SEVERITY_COLOR, SEVERITY_LABEL } from "../lib/severity";
import { Link, useSearchParams } from "../router";

const SINCE: { value: string; label: string; hours?: number }[] = [
  { value: "", label: "전체 기간" },
  { value: "24h", label: "최근 24시간", hours: 24 },
  { value: "7d", label: "최근 7일", hours: 24 * 7 },
  { value: "30d", label: "최근 30일", hours: 24 * 30 },
];

const dayFmt = new Intl.DateTimeFormat("ko-KR", { year: "numeric", month: "long", day: "numeric", weekday: "short" });
const timeFmt = new Intl.DateTimeFormat("ko-KR", { hour: "2-digit", minute: "2-digit", hour12: false });

type ScanGroup = { scanId: number; target: string | null; at: string; items: Change[] };
type DayGroup = { day: string; scans: ScanGroup[] };

/** 목록(최신순)을 날짜 → 스캔 단위로 묶는다. 같은 스캔의 변화는 한 묶음으로 보인다. */
export function groupTimeline(items: Change[]): DayGroup[] {
  const days: DayGroup[] = [];
  for (const c of items) {
    const day = dayFmt.format(new Date(c.created_at));
    let d = days[days.length - 1];
    if (!d || d.day !== day) days.push((d = { day, scans: [] }));
    let s = d.scans[d.scans.length - 1];
    if (!s || s.scanId !== c.scan_job_id) d.scans.push((s = { scanId: c.scan_job_id, target: c.target_value ?? null, at: c.created_at, items: [] }));
    s.items.push(c);
  }
  return days;
}

function ChangeFilters() {
  const [params, setParams] = useSearchParams();
  const [ip, setIp] = useState(params.get("ip") ?? "");
  const targets = useQuery({ queryKey: ["targets", "all"], queryFn: () => unwrap(api.GET("/api/v1/targets", { params: { query: { limit: 200 } } })) });
  const update = (fn: (next: URLSearchParams) => void) => {
    const next = new URLSearchParams(params);
    fn(next);
    next.delete("offset");
    setParams(next);
  };
  const toggle = (key: string, value: string) =>
    update((next) => {
      const cur = next.getAll(key);
      next.delete(key);
      for (const v of cur.includes(value) ? cur.filter((x) => x !== value) : [...cur, value]) next.append(key, v);
    });
  const setOne = (key: string, value: string) => update((next) => (value ? next.set(key, value) : next.delete(key)));
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        <span className="w-14 text-xs text-slate-500">유형</span>
        {CHANGE_TYPES.map((t) => (
          <Chip key={t} active={params.getAll("type").includes(t)} onClick={() => toggle("type", t)}>
            <span aria-hidden className={cx("h-2 w-2 rounded-full", CHANGE_TONE[t].dot)} />
            {CHANGE_LABEL[t]}
          </Chip>
        ))}
      </div>
      <div className="flex flex-wrap items-center gap-2">
        <span className="w-14 text-xs text-slate-500">심각도</span>
        {SEVERITIES.map((s) => (
          <Chip key={s} active={params.getAll("severity").includes(s)} onClick={() => toggle("severity", s)} color={SEVERITY_COLOR[s]}>
            {SEVERITY_LABEL[s]}
          </Chip>
        ))}
        <span className="text-xs text-slate-600">(Finding 변화에만 적용)</span>
      </div>
      <form
        className="flex flex-wrap items-center gap-2"
        onSubmit={(e) => {
          e.preventDefault();
          setOne("ip", ip.trim());
        }}
      >
        <Select aria-label="대상" className="w-52" value={params.get("target_id") ?? ""} onChange={(e) => setOne("target_id", e.target.value)}>
          <option value="">모든 대상</option>
          {targets.data?.items.map((t) => (
            <option key={t.id} value={t.id}>
              {t.value}
              {t.label ? ` (${t.label})` : ""}
            </option>
          ))}
        </Select>
        <Select aria-label="기간" className="w-36" value={params.get("since") ?? ""} onChange={(e) => setOne("since", e.target.value)}>
          {SINCE.map((s) => (
            <option key={s.value} value={s.value}>
              {s.label}
            </option>
          ))}
        </Select>
        <Input aria-label="IP" className="w-44 font-mono" placeholder="IP" value={ip} onChange={(e) => setIp(e.target.value)} />
        <Button type="submit">검색</Button>
        <label className="ml-2 inline-flex cursor-pointer items-center gap-2 text-sm text-slate-300">
          <input
            type="checkbox"
            className="accent-sky-500"
            checked={params.get("baseline") === "0"}
            onChange={(e) => setOne("baseline", e.target.checked ? "0" : "")}
          />
          첫 스캔(기준선) 숨기기
        </label>
        {params.toString() && (
          <Button
            type="button"
            variant="ghost"
            onClick={() => {
              setIp("");
              setParams(new URLSearchParams());
            }}
          >
            필터 초기화
          </Button>
        )}
      </form>
    </div>
  );
}

export function ChangeLine({ c, showWhen }: { c: Change; showWhen?: boolean }) {
  const d = changeDetail(c);
  const tone = CHANGE_TONE[c.change_type] ?? CHANGE_TONE.version_changed;
  return (
    <li className="flex items-start gap-3 py-1.5" data-testid={`change-${c.change_type}`}>
      <span aria-hidden className={cx("mt-1 flex h-4 w-4 shrink-0 items-center justify-center rounded-full text-[10px] font-bold text-slate-950", tone.dot)}>
        {tone.mark}
      </span>
      <div className="min-w-0 flex-1">
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-xs font-medium text-slate-400">{CHANGE_LABEL[c.change_type] ?? c.change_type}</span>
          {(c.change_type === "new_finding" || c.change_type === "resolved_finding") && <SeverityBadge severity={String(d.severity ?? "")} />}
          {isBaseline(c) && <Badge className="bg-slate-800 text-slate-500">기준선</Badge>}
          {showWhen && <span className="text-xs text-slate-600">{fmtDate(c.created_at)}</span>}
        </div>
        <p className="break-words font-mono text-sm text-slate-200">{describeChange(c)}</p>
      </div>
    </li>
  );
}

function Timeline({ items }: { items: Change[] }) {
  return (
    <ol className="space-y-8" data-testid="change-timeline">
      {groupTimeline(items).map((day) => (
        <li key={day.day}>
          <h3 className="mb-3 text-sm font-semibold text-slate-300">{day.day}</h3>
          <ol className="relative space-y-5 border-l border-slate-800 pl-6">
            {day.scans.map((s) => {
              const counts = new Map<string, number>();
              for (const c of s.items) counts.set(c.change_type, (counts.get(c.change_type) ?? 0) + 1);
              return (
                <li key={`${s.scanId}-${s.at}`} className="relative">
                  <span aria-hidden className="absolute -left-[29px] top-1.5 h-2.5 w-2.5 rounded-full border-2 border-slate-950 bg-sky-500" />
                  <div className="mb-1 flex flex-wrap items-baseline gap-x-3 gap-y-1">
                    <span className="text-sm tabular-nums text-slate-400">{timeFmt.format(new Date(s.at))}</span>
                    <Link to={`/scans/${s.scanId}`} className="text-sm font-medium text-sky-300 hover:underline">
                      스캔 #{s.scanId}
                    </Link>
                    {s.target && <span className="font-mono text-xs text-slate-500">{s.target}</span>}
                    <span className="text-xs text-slate-500">
                      {[...counts].map(([t, n]) => `${CHANGE_LABEL[t] ?? t} ${n}`).join(" · ")}
                    </span>
                  </div>
                  <ul className="divide-y divide-slate-800/60">
                    {s.items.map((c) => (
                      <ChangeLine key={c.id} c={c} />
                    ))}
                  </ul>
                </li>
              );
            })}
          </ol>
        </li>
      ))}
    </ol>
  );
}

export default function Changes() {
  const [params, setParams] = useSearchParams();
  const offset = Number(params.get("offset") ?? 0);
  const limit = 100;
  const targetId = params.get("target_id");
  const since = SINCE.find((s) => s.value === params.get("since"))?.hours;
  // 기간은 분 단위로 잘라 쿼리 키가 렌더마다 바뀌지 않게 한다
  const sinceIso = since ? new Date(Math.floor(Date.now() / 60_000) * 60_000 - since * 3_600_000).toISOString() : undefined;
  const query = {
    change_type: params.getAll("type"),
    severity: params.getAll("severity"),
    target_id: targetId && /^\d+$/.test(targetId) ? Number(targetId) : undefined,
    ip: params.get("ip") ?? undefined,
    include_baseline: params.get("baseline") !== "0",
    since: sinceIso,
    limit,
    offset,
  };
  const q = useQuery({ queryKey: ["changes", "timeline", query], queryFn: () => unwrap(api.GET("/api/v1/changes", { params: { query } })) });
  const filtered = [...params.keys()].some((k) => k !== "offset");
  return (
    <>
      <PageHeader title="Changes" description="스캔이 끝날 때마다 직전 성공 스캔과 비교해 기록한 변화. 같은 스캔의 변화는 한 묶음으로 보입니다." />
      <Card title="필터" className="mb-6">
        <ChangeFilters />
      </Card>
      <Card title="타임라인" actions={q.data && <span className="text-xs text-slate-500">{q.data.total}건</span>}>
        <QueryView
          query={q}
          isEmpty={(d) => d.total === 0}
          empty={
            filtered ? (
              <EmptyState title="조건에 맞는 변화가 없습니다">필터를 바꾸거나 초기화하세요.</EmptyState>
            ) : (
              <EmptyState title="아직 기록된 변화가 없습니다">스캔이 완료되면 이전 스캔과 비교한 변화가 여기에 쌓입니다.</EmptyState>
            )
          }
        >
          {(d) => (
            <>
              <Timeline items={d.items} />
              <div className="mt-6">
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
              </div>
            </>
          )}
        </QueryView>
      </Card>
    </>
  );
}
