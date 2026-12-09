// 감사 로그 조회 (admin 전용). 필터는 URL 쿼리에 두어 새로고침·공유해도 유지된다.
import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { api, unwrap } from "../api/client";
import type { AuditLog } from "../api/types";
import { Badge, Button, Card, DownloadButton, EmptyState, Field, Input, JsonView, Modal, PageHeader, Pagination, QueryView, Select, Table, cx, td, th } from "../components/ui";
import { exportQuery } from "../lib/download";
import { fmtDate } from "../lib/format";
import { useSearchParams } from "../router";

const PAGE = 50;
const SINCE: { value: string; label: string; hours?: number }[] = [
  { value: "", label: "전체 기간" },
  { value: "24h", label: "최근 24시간", hours: 24 },
  { value: "7d", label: "최근 7일", hours: 24 * 7 },
  { value: "30d", label: "최근 30일", hours: 24 * 30 },
];

function actionTone(action: string): string {
  if (action.startsWith("auth.")) return "border-amber-700/60 bg-amber-950/40 text-amber-200";
  if (action.endsWith(".delete") || action.includes("cancel")) return "border-rose-800/60 bg-rose-950/40 text-rose-200";
  if (action.startsWith("user.") || action.startsWith("team.")) return "border-violet-800/60 bg-violet-950/40 text-violet-200";
  return "border-slate-700 bg-slate-800 text-slate-200";
}

function summary(l: AuditLog): string {
  const d = l.detail ?? {};
  const parts: string[] = [];
  for (const [k, v] of Object.entries(d)) {
    if (v && typeof v === "object" && "from" in (v as object) && "to" in (v as object)) {
      const c = v as { from: unknown; to: unknown };
      parts.push(`${k}: ${JSON.stringify(c.from)} → ${JSON.stringify(c.to)}`);
    } else if (typeof v !== "object" || v === null) {
      parts.push(`${k}=${String(v)}`);
    }
  }
  return parts.join(" · ");
}

function toQuery(params: URLSearchParams) {
  const since = SINCE.find((s) => s.value === params.get("since"));
  return {
    actor: params.get("actor") || undefined,
    action: params.get("action") || undefined,
    object_type: params.get("object_type") || undefined,
    object_id: params.get("object_id") || undefined,
    since: since?.hours ? new Date(Date.now() - since.hours * 3600_000).toISOString() : undefined,
  };
}

function Filters() {
  const [params, setParams] = useSearchParams();
  const facets = useQuery({ queryKey: ["audit-facets"], queryFn: () => unwrap(api.GET("/api/v1/audit-logs/facets")), staleTime: 60_000 });
  const [actor, setActor] = useState(params.get("actor") ?? "");
  const [objectId, setObjectId] = useState(params.get("object_id") ?? "");
  const set = (k: string, v: string) => {
    const next = new URLSearchParams(params);
    if (v) next.set(k, v);
    else next.delete(k);
    next.delete("offset");
    setParams(next);
  };
  const actions = facets.data?.actions ?? [];
  const prefixes = [...new Set(actions.map((a) => a.split(".")[0] + "."))];
  return (
    <form
      className="flex flex-wrap items-end gap-3"
      onSubmit={(e) => {
        e.preventDefault();
        const next = new URLSearchParams(params);
        for (const [k, v] of [["actor", actor.trim()], ["object_id", objectId.trim()]] as const) {
          if (v) next.set(k, v);
          else next.delete(k);
        }
        next.delete("offset");
        setParams(next);
      }}
    >
      <Field label="행위" htmlFor="audit-action">
        <Select id="audit-action" className="w-52" value={params.get("action") ?? ""} onChange={(e) => set("action", e.target.value)}>
          <option value="">전체</option>
          {prefixes.map((p) => (
            <option key={p} value={p}>
              {p}* (전체)
            </option>
          ))}
          {actions.map((a) => (
            <option key={a} value={a}>
              {a}
            </option>
          ))}
        </Select>
      </Field>
      <Field label="대상 유형" htmlFor="audit-type">
        <Select id="audit-type" className="w-40" value={params.get("object_type") ?? ""} onChange={(e) => set("object_type", e.target.value)}>
          <option value="">전체</option>
          {(facets.data?.object_types ?? []).map((t) => (
            <option key={t} value={t}>
              {t}
            </option>
          ))}
        </Select>
      </Field>
      <Field label="기간" htmlFor="audit-since">
        <Select id="audit-since" className="w-36" value={params.get("since") ?? ""} onChange={(e) => set("since", e.target.value)}>
          {SINCE.map((s) => (
            <option key={s.value} value={s.value}>
              {s.label}
            </option>
          ))}
        </Select>
      </Field>
      <Field label="사용자 (정확히 일치)" htmlFor="audit-actor">
        <Input id="audit-actor" className="w-56" placeholder="예: admin@example.com" value={actor} onChange={(e) => setActor(e.target.value)} />
      </Field>
      <Field label="대상 ID" htmlFor="audit-oid">
        <Input id="audit-oid" className="w-24" value={objectId} onChange={(e) => setObjectId(e.target.value)} />
      </Field>
      <Button type="submit">적용</Button>
    </form>
  );
}

export default function AuditLogs() {
  const [params, setParams] = useSearchParams();
  const offset = Number(params.get("offset") ?? 0);
  const query = toQuery(params);
  const [open, setOpen] = useState<AuditLog | null>(null);
  const logs = useQuery({
    queryKey: ["audit-logs", query, offset],
    queryFn: () => unwrap(api.GET("/api/v1/audit-logs", { params: { query: { ...query, limit: PAGE, offset } } })),
  });
  const csvQuery = new URLSearchParams(Object.entries(query).filter(([, v]) => v) as [string, string][]);
  return (
    <div className="space-y-6">
      <PageHeader
        title="Audit Log"
        description="누가 언제 무엇을 했는지. 스캔 요청·취소, 스코프·대상·설정 변경, 역할 변경, 비상 접근 사용 등이 기록됩니다."
        actions={
          <DownloadButton url={`/api/v1/export/audit.csv${exportQuery(csvQuery)}`} filename="audit.csv">
            CSV 내보내기
          </DownloadButton>
        }
      />
      <Card>
        <Filters />
      </Card>
      <Card>
        <QueryView query={logs} isEmpty={(d) => d.items.length === 0} empty={<EmptyState title="조건에 맞는 감사 로그가 없습니다" />}>
          {(d) => (
            <>
              <Table>
                <thead>
                  <tr>
                    <th className={th}>시각</th>
                    <th className={th}>사용자</th>
                    <th className={th}>행위</th>
                    <th className={th}>대상</th>
                    <th className={th}>내용</th>
                    <th className={th}>IP</th>
                  </tr>
                </thead>
                <tbody>
                  {d.items.map((l) => (
                    <tr key={l.id} className="cursor-pointer hover:bg-slate-900/60" onClick={() => setOpen(l)} data-testid="audit-row">
                      <td className={cx(td, "whitespace-nowrap text-slate-400")}>{fmtDate(l.created_at)}</td>
                      <td className={cx(td, "max-w-48 truncate")} title={l.actor}>
                        {l.actor}
                      </td>
                      <td className={td}>
                        <Badge className={actionTone(l.action)}>{l.action}</Badge>
                      </td>
                      <td className={cx(td, "whitespace-nowrap text-slate-400")}>
                        {l.object_type}
                        {l.object_id ? ` #${l.object_id}` : ""}
                      </td>
                      <td className={cx(td, "max-w-sm truncate text-xs text-slate-400")} title={summary(l)}>
                        {summary(l)}
                      </td>
                      <td className={cx(td, "whitespace-nowrap font-mono text-xs text-slate-500")}>{l.client_ip ?? "—"}</td>
                    </tr>
                  ))}
                </tbody>
              </Table>
              <Pagination
                total={d.total}
                limit={PAGE}
                offset={offset}
                onChange={(o) => {
                  const next = new URLSearchParams(params);
                  if (o) next.set("offset", String(o));
                  else next.delete("offset");
                  setParams(next);
                }}
              />
            </>
          )}
        </QueryView>
      </Card>
      {open && (
        <Modal title={`${open.action} — ${fmtDate(open.created_at)}`} onClose={() => setOpen(null)} wide>
          <dl className="mb-3 grid grid-cols-[8rem_1fr] gap-y-1 text-sm">
            <dt className="text-slate-500">사용자</dt>
            <dd className="text-slate-200">{open.actor}</dd>
            <dt className="text-slate-500">대상</dt>
            <dd className="text-slate-200">
              {open.object_type} {open.object_id ?? ""}
            </dd>
            <dt className="text-slate-500">IP</dt>
            <dd className="font-mono text-slate-200">{open.client_ip ?? "—"}</dd>
          </dl>
          <JsonView value={open.detail} />
        </Modal>
      )}
    </div>
  );
}
