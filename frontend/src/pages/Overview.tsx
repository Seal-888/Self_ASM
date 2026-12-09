import { useQuery } from "@tanstack/react-query";
import { Bar, BarChart, CartesianGrid, Cell, LabelList, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { api, unwrap } from "../api/client";
import type { Change, Overview as OverviewData } from "../api/types";
import { Card, EmptyState, PageHeader, QueryView, RiskBar, SeverityBadge, Stat, Table, td, th } from "../components/ui";
import { fmtDate, fmtRelative } from "../lib/format";
import { SEVERITIES, SEVERITY_COLOR, SEVERITY_LABEL } from "../lib/severity";
import { Link, navigate } from "../router";

const CHANGE_LABEL: Record<string, string> = {
  new_host: "새 호스트",
  new_port: "새 포트",
  closed_port: "닫힌 포트",
  new_finding: "새 Finding",
  resolved_finding: "해결된 Finding",
  version_changed: "버전 변경",
};

export function describeChange(c: Change): string {
  const d = c.detail as Record<string, string | number | boolean | undefined>;
  const where = d.port ? `${d.ip}:${d.port}` : String(d.ip ?? "");
  switch (c.change_type) {
    case "new_host":
      return `${d.ip} 발견`;
    case "new_port":
      return `${where} 열림${d.reopened ? " (다시 열림)" : ""}`;
    case "closed_port":
      return `${where} 닫힘`;
    case "new_finding":
      return `${where} · ${d.title ?? ""}${d.regression ? " (재발)" : ""}`;
    case "version_changed":
      return `${where} ${d.before} → ${d.after}`;
    default:
      return where;
  }
}

function SeverityChart({ data }: { data: OverviewData["findings_by_severity"] }) {
  const rows = SEVERITIES.map((s) => ({ key: s, name: SEVERITY_LABEL[s], count: data[s] ?? 0 }));
  return (
    <div className="h-64" data-testid="severity-chart">
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={rows} margin={{ top: 20, right: 8, left: -16, bottom: 0 }} barCategoryGap="28%">
          <CartesianGrid vertical={false} stroke="#1e293b" />
          <XAxis dataKey="name" tickLine={false} axisLine={{ stroke: "#334155" }} tick={{ fill: "#94a3b8", fontSize: 12 }} />
          <YAxis allowDecimals={false} tickLine={false} axisLine={false} tick={{ fill: "#64748b", fontSize: 12 }} />
          <Tooltip
            cursor={{ fill: "#1e293b80" }}
            contentStyle={{ background: "#0f172a", border: "1px solid #334155", borderRadius: 8, fontSize: 12 }}
            labelStyle={{ color: "#e2e8f0" }}
            itemStyle={{ color: "#cbd5e1" }}
            formatter={(v) => [`${v}건`, "open"]}
          />
          <Bar
            dataKey="count"
            radius={[4, 4, 0, 0]}
            isAnimationActive={false}
            cursor="pointer"
            onClick={(entry) => {
              const key = (entry as unknown as { key?: string }).key;
              if (key) navigate(`/findings?severity=${key}&status=open`);
            }}
          >
            {rows.map((r) => (
              <Cell key={r.key} fill={SEVERITY_COLOR[r.key]} />
            ))}
            <LabelList dataKey="count" position="top" fill="#cbd5e1" fontSize={12} />
          </Bar>
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}

export default function Overview() {
  const q = useQuery({ queryKey: ["overview"], queryFn: () => unwrap(api.GET("/api/v1/overview")), refetchInterval: 30_000 });
  return (
    <>
      <PageHeader title="Overview" description="등록된 대상 전체의 공격 표면 요약" />
      <QueryView
        query={q}
        isEmpty={(d) => d.hosts === 0 && Object.keys(d.scans_by_status).length === 0}
        empty={
          <EmptyState title="아직 스캔 결과가 없습니다" action={<Link className="text-sm text-sky-400 hover:underline" to="/targets">대상 등록하고 스캔하기 →</Link>}>
            스코프(Settings)에 허용 대역을 넣고, Targets에서 대상을 등록한 뒤 스캔을 실행하세요.
          </EmptyState>
        }
      >
        {(d) => (
          <div className="space-y-6">
            <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
              <Stat label="자산(호스트)" value={d.hosts} hint={`노출된 호스트 ${d.exposed_hosts}`} />
              <Stat label="열린 포트" value={d.open_ports} />
              <Stat label="Open Finding" value={d.open_findings} hint={`Critical ${d.findings_by_severity.critical ?? 0} · High ${d.findings_by_severity.high ?? 0}`} />
              <Stat label="마지막 스캔" value={<span className="text-xl">{fmtRelative(d.last_scan_at)}</span>} hint={fmtDate(d.last_scan_at)} />
            </div>

            <div className="grid gap-6 xl:grid-cols-5">
              <Card title="심각도별 Open Finding" className="xl:col-span-3">
                {d.open_findings === 0 ? <EmptyState title="Open Finding이 없습니다" /> : <SeverityChart data={d.findings_by_severity} />}
              </Card>
              <Card title="최근 변화" className="xl:col-span-2">
                {d.recent_changes.length === 0 ? (
                  <EmptyState title="기록된 변화가 없습니다" />
                ) : (
                  <ul className="divide-y divide-slate-800" data-testid="recent-changes">
                    {d.recent_changes.map((c) => (
                      <li key={c.id} className="flex items-start justify-between gap-3 py-2.5">
                        <div className="min-w-0">
                          <p className="text-xs font-medium text-slate-400">
                            {CHANGE_LABEL[c.change_type] ?? c.change_type}
                            {c.change_type === "new_finding" && (
                              <span className="ml-2 align-middle">
                                <SeverityBadge severity={String((c.detail as { severity?: string }).severity)} />
                              </span>
                            )}
                          </p>
                          <p className="truncate text-sm text-slate-200">{describeChange(c)}</p>
                        </div>
                        <Link className="shrink-0 text-xs text-slate-500 hover:text-slate-200" to={`/scans/${c.scan_job_id}`} title={fmtDate(c.created_at)}>
                          {fmtRelative(c.created_at)}
                        </Link>
                      </li>
                    ))}
                  </ul>
                )}
              </Card>
            </div>

            <Card title="위험 Top 10 호스트">
              {d.top_hosts.length === 0 ? (
                <EmptyState title="위험 점수가 있는 호스트가 없습니다" />
              ) : (
                <Table>
                  <thead>
                    <tr>
                      <th className={th}>IP</th>
                      <th className={th}>위험 점수</th>
                      <th className={th}>최고 심각도</th>
                      <th className={th}>열린 포트</th>
                      <th className={th}>Open Finding</th>
                      <th className={th}>마지막 확인</th>
                    </tr>
                  </thead>
                  <tbody>
                    {d.top_hosts.map((h) => (
                      <tr key={h.id} className="hover:bg-slate-800/40">
                        <td className={td}>
                          <Link className="font-mono text-sky-300 hover:underline" to={`/assets/${h.id}`}>
                            {h.ip}
                          </Link>
                        </td>
                        <td className={td}>
                          <RiskBar score={h.risk_score} />
                        </td>
                        <td className={td}>
                          <SeverityBadge severity={h.max_severity} />
                        </td>
                        <td className={`${td} tabular-nums`}>{h.open_ports}</td>
                        <td className={`${td} tabular-nums`}>{h.open_findings}</td>
                        <td className={`${td} text-slate-400`}>{fmtRelative(h.last_seen)}</td>
                      </tr>
                    ))}
                  </tbody>
                </Table>
              )}
            </Card>
          </div>
        )}
      </QueryView>
    </>
  );
}
