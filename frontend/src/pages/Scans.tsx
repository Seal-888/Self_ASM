import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useAuth } from "../auth";
import { useState } from "react";
import { api, errorMessage, unwrap } from "../api/client";
import { STAGES, STAGE_LABEL, TERMINAL, useScanStream } from "../api/hooks";
import type { Scan, ScanProgress, StageProgress } from "../api/types";
import {
  Button,
  Card,
  DownloadButton,
  EmptyState,
  InlineError,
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
import { fetchText } from "../lib/download";
import { fmtDate, fmtDuration, fmtRelative } from "../lib/format";
import { ChangeLine } from "./Changes";
import { Link, navigate, useSearchParams } from "../router";

function ProgressBar({ percent, status }: { percent: number; status: string }) {
  const color = status === "failed" ? "bg-rose-500" : status === "cancelled" ? "bg-slate-500" : status === "partial" ? "bg-amber-500" : status === "succeeded" ? "bg-emerald-500" : "bg-sky-500";
  return (
    <div className="flex items-center gap-2" role="progressbar" aria-valuenow={percent} aria-valuemin={0} aria-valuemax={100}>
      <div className="h-1.5 w-28 overflow-hidden rounded-full bg-slate-800">
        <div className={cx("h-full rounded-full transition-[width] duration-500", color)} style={{ width: `${percent}%` }} />
      </div>
      <span className="w-9 text-right text-xs tabular-nums text-slate-400">{percent}%</span>
    </div>
  );
}

const STAGE_STYLE: Record<string, { dot: string; text: string; label: string }> = {
  pending: { dot: "border border-slate-600", text: "text-slate-500", label: "대기" },
  running: { dot: "bg-sky-400 animate-pulse", text: "text-sky-200", label: "실행 중" },
  done: { dot: "bg-emerald-500", text: "text-slate-200", label: "완료" },
  skipped: { dot: "bg-slate-600", text: "text-slate-500", label: "건너뜀" },
  failed: { dot: "bg-rose-500", text: "text-rose-200", label: "실패" },
  cancelled: { dot: "bg-slate-500", text: "text-slate-400", label: "취소" },
};

function stageCounts(s: StageProgress): string {
  const skip = new Set(["status", "error"]);
  return Object.entries(s)
    .filter(([k, v]) => !skip.has(k) && typeof v === "number")
    .map(([k, v]) => `${k} ${v}`)
    .join(" · ");
}

function StageList({ progress }: { progress: ScanProgress }) {
  return (
    <ol className="space-y-1" data-testid="stage-list">
      {STAGES.map((name) => {
        const s: StageProgress = progress.stages?.[name] ?? { status: "pending", error: null };
        const st = STAGE_STYLE[s.status] ?? STAGE_STYLE.pending;
        const counts = stageCounts(s);
        return (
          <li key={name} data-stage={name} data-status={s.status} className="flex items-start gap-3 rounded-md px-2 py-1.5 hover:bg-slate-800/40">
            <span className={cx("mt-1.5 h-2.5 w-2.5 shrink-0 rounded-full", st.dot)} aria-hidden />
            <div className="min-w-0 flex-1">
              <div className="flex items-baseline justify-between gap-3">
                <span className={cx("text-sm", st.text)}>{STAGE_LABEL[name]}</span>
                <span className="text-xs text-slate-500">{st.label}</span>
              </div>
              {counts && <p className="text-xs text-slate-500">{counts}</p>}
              {s.error && <p className="mt-0.5 break-words text-xs text-rose-300">{s.error}</p>}
            </div>
          </li>
        );
      })}
    </ol>
  );
}

function CancelButton({ scan }: { scan: Scan }) {
  const qc = useQueryClient();
  const { can } = useAuth();
  const cancel = useMutation({
    mutationFn: () => unwrap(api.POST("/api/v1/scans/{scan_id}/cancel", { params: { path: { scan_id: scan.id } } })),
    onSuccess: (s) => {
      qc.setQueryData(["scan", scan.id], s);
      qc.invalidateQueries({ queryKey: ["scans"] });
    },
  });
  if (TERMINAL.has(scan.status) || !can("operator")) return null;
  return (
    <span className="inline-flex flex-col items-end gap-1">
      <Button
        variant="danger"
        size="sm"
        busy={cancel.isPending}
        disabled={scan.cancel_requested}
        onClick={(e) => {
          e.stopPropagation();
          cancel.mutate();
        }}
      >
        {scan.cancel_requested ? "취소 요청됨" : "취소"}
      </Button>
      {cancel.error && <span className="text-xs text-rose-400">{errorMessage(cancel.error)}</span>}
    </span>
  );
}

/** 목록의 진행 중인 행은 각자 WebSocket으로 진행률을 받는다. */
function LiveRow({ scan }: { scan: Scan }) {
  const active = !TERMINAL.has(scan.status);
  const { message } = useScanStream(scan.id, active);
  const status = message?.status ?? scan.status;
  const progress = message?.progress ?? scan.progress;
  const current = progress.current_stage;
  return (
    <tr className="cursor-pointer hover:bg-slate-800/40" onClick={() => navigate(`/scans/${scan.id}`)} data-testid={`scan-row-${scan.id}`}>
      <td className={`${td} tabular-nums text-slate-400`}>
        <Link to={`/scans/${scan.id}`} className="hover:text-slate-100" onClick={(e) => e.stopPropagation()}>
          #{scan.id}
        </Link>
      </td>
      <td className={`${td} font-mono`}>{scan.target_value}</td>
      <td className={td}>{scan.profile}</td>
      <td className={td}>
        <ScanStatusBadge status={status} />
      </td>
      <td className={td}>
        <ProgressBar percent={progress.percent ?? 0} status={status} />
        {current && !TERMINAL.has(status) && <p className="mt-1 text-xs text-slate-500">{STAGE_LABEL[current] ?? current}</p>}
        {scan.error && TERMINAL.has(status) && <p className="mt-1 max-w-xs truncate text-xs text-rose-300" title={scan.error}>{scan.error}</p>}
      </td>
      <td className={`${td} text-slate-400`} title={fmtDate(scan.created_at)}>
        {fmtRelative(scan.created_at)}
      </td>
      <td className={`${td} tabular-nums text-slate-400`}>{fmtDuration(scan.started_at, scan.finished_at)}</td>
      <td className={`${td} text-right`}>
        <CancelButton scan={{ ...scan, status }} />
      </td>
    </tr>
  );
}

const STATUS_FILTERS = ["", "queued", "running", "succeeded", "partial", "failed", "cancelled"];

function ScanList() {
  const [params, setParams] = useSearchParams();
  const status = params.get("status") ?? "";
  const offset = Number(params.get("offset") ?? 0);
  const limit = 25;
  const q = useQuery({
    queryKey: ["scans", { status, offset }],
    queryFn: () => unwrap(api.GET("/api/v1/scans", { params: { query: { status: status || undefined, limit, offset } } })),
    // 새 잡이 생기거나 대기→실행 전환을 반영 (진행률 자체는 WebSocket)
    refetchInterval: 10_000,
  });
  return (
    <Card
      title="스캔 잡"
      actions={
        <Select
          aria-label="상태 필터"
          className="w-36 py-1"
          value={status}
          onChange={(e) => {
            const next = new URLSearchParams(params);
            if (e.target.value) next.set("status", e.target.value);
            else next.delete("status");
            next.delete("offset");
            setParams(next);
          }}
        >
          {STATUS_FILTERS.map((s) => (
            <option key={s} value={s}>
              {s || "전체 상태"}
            </option>
          ))}
        </Select>
      }
    >
      <QueryView
        query={q}
        isEmpty={(d) => d.total === 0}
        empty={
          <EmptyState title={status ? "조건에 맞는 스캔이 없습니다" : "아직 실행한 스캔이 없습니다"} action={<Link to="/targets" className="text-sm text-sky-400 hover:underline">Targets에서 스캔 실행 →</Link>} />
        }
      >
        {(d) => (
          <>
            <Table>
              <thead>
                <tr>
                  <th className={th}>ID</th>
                  <th className={th}>대상</th>
                  <th className={th}>프로파일</th>
                  <th className={th}>상태</th>
                  <th className={th}>진행률</th>
                  <th className={th}>요청</th>
                  <th className={th}>소요</th>
                  <th className={th} />
                </tr>
              </thead>
              <tbody>
                {d.items.map((s) => (
                  <LiveRow key={s.id} scan={s} />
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

const REPORT_STATUS: Record<string, string> = { none: "없음", pending: "생성 중…", ready: "준비됨", failed: "생성 실패" };

/** 스캔 요약 리포트. HTML은 sandbox iframe(스크립트 차단, 별도 origin)으로만 보여주고, PDF는 worker가 만든 파일을 받는다. */
function ReportCard({ scan, status }: { scan: Scan; status: string }) {
  const qc = useQueryClient();
  const { can } = useAuth();
  const [preview, setPreview] = useState<string | null>(null);
  const [loadingPreview, setLoadingPreview] = useState(false);
  const [previewError, setPreviewError] = useState<unknown>(null);
  const report = useQuery({
    queryKey: ["report", scan.id, status],
    queryFn: () => unwrap(api.GET("/api/v1/scans/{scan_id}/report", { params: { path: { scan_id: scan.id } } })),
    refetchInterval: (q) => (q.state.data?.status === "pending" ? 2000 : false),
  });
  const regenerate = useMutation({
    mutationFn: () => unwrap(api.POST("/api/v1/scans/{scan_id}/report", { params: { path: { scan_id: scan.id } } })),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["report", scan.id] }),
  });
  const r = report.data;
  const base = `/api/v1/scans/${scan.id}`;
  return (
    <Card title="요약 리포트" actions={r && <span className="text-xs text-slate-500" data-testid="report-status">PDF {REPORT_STATUS[r.status] ?? r.status}</span>}>
      <div className="flex flex-wrap gap-2">
        <Button
          size="sm"
          busy={loadingPreview}
          onClick={async () => {
            setLoadingPreview(true);
            setPreviewError(null);
            try {
              setPreview(await fetchText(`${base}/report.html`));
            } catch (e) {
              setPreviewError(e);
            } finally {
              setLoadingPreview(false);
            }
          }}
        >
          HTML 미리보기
        </Button>
        {r?.status === "ready" && (
          <DownloadButton size="sm" variant="primary" url={`${base}/report.pdf`} filename={`asm-scan-${scan.id}.pdf`}>
            PDF 다운로드
          </DownloadButton>
        )}
        {r && r.status !== "pending" && can("operator") && (
          <Button size="sm" variant="ghost" busy={regenerate.isPending} onClick={() => regenerate.mutate()}>
            {r.status === "none" ? "PDF 생성" : "PDF 다시 생성"}
          </Button>
        )}
      </div>
      {r?.status === "ready" && r.generated_at && (
        <p className="mt-2 text-xs text-slate-500">
          {fmtDate(r.generated_at)} 생성 · {Math.round((r.size ?? 0) / 1024)} KB
        </p>
      )}
      {r?.status === "failed" && <p className="mt-2 break-words text-xs text-rose-400">{r.error}</p>}
      <div className="mt-2 space-y-2">
        <InlineError error={previewError} />
        <InlineError error={regenerate.error} />
      </div>
      {preview != null && (
        <Modal wide title={`스캔 #${scan.id} 요약 리포트`} onClose={() => setPreview(null)}>
          <iframe title="리포트 미리보기" sandbox="" srcDoc={preview} className="h-[65vh] w-full rounded-md bg-white" data-testid="report-preview" />
        </Modal>
      )}
    </Card>
  );
}

function ScanDetail({ id }: { id: number }) {
  const q = useQuery({ queryKey: ["scan", id], queryFn: () => unwrap(api.GET("/api/v1/scans/{scan_id}", { params: { path: { scan_id: id } } })) });
  const active = !!q.data && !TERMINAL.has(q.data.status);
  const stream = useScanStream(id, active);
  const changes = useQuery({
    queryKey: ["changes", id, q.data?.status],
    queryFn: () => unwrap(api.GET("/api/v1/changes", { params: { query: { scan_job_id: id, limit: 100 } } })),
    enabled: !!q.data && TERMINAL.has(q.data.status),
  });

  return (
    <>
      <PageHeader
        title={`스캔 #${id}`}
        description={<Link to="/scans" className="text-sky-400 hover:underline">← 스캔 목록</Link>}
        actions={q.data && <CancelButton scan={q.data} />}
      />
      <QueryView query={q}>
        {(scan) => {
          const progress = stream.message?.progress ?? scan.progress;
          const status = stream.message?.status ?? scan.status;
          const stats = scan.stats as Record<string, unknown>;
          const stageErrors = (stats.stage_errors ?? {}) as Record<string, string>;
          return (
            <div className="grid gap-6 lg:grid-cols-3">
              <div className="space-y-6 lg:col-span-2">
                <Card
                  title="진행 상황"
                  actions={
                    <span className="flex items-center gap-3 text-xs text-slate-500">
                      {active && (stream.connected ? <span className="text-emerald-400">● 실시간</span> : <span>{stream.error ?? "연결 중…"}</span>)}
                      <ScanStatusBadge status={status} />
                    </span>
                  }
                >
                  <div className="mb-4">
                    <ProgressBar percent={progress.percent ?? 0} status={status} />
                  </div>
                  <StageList progress={progress} />
                </Card>
                {scan.error && (
                  <Card title="실패 사유">
                    <p className="whitespace-pre-wrap break-words font-mono text-sm text-rose-200" data-testid="scan-error">{scan.error}</p>
                  </Card>
                )}
                {Object.keys(stageErrors).length > 0 && (
                  <Card title="단계 오류 (부분 완료)">
                    <ul className="space-y-2 text-sm">
                      {Object.entries(stageErrors).map(([k, v]) => (
                        <li key={k}>
                          <span className="font-medium text-amber-200">{STAGE_LABEL[k] ?? k}</span>
                          <p className="break-words font-mono text-xs text-slate-400">{v}</p>
                        </li>
                      ))}
                    </ul>
                  </Card>
                )}
                {TERMINAL.has(status) && (
                  <Card
                    title="이번 스캔의 변화"
                    actions={
                      <Link to={`/changes?target_id=${scan.target_id}`} className="text-xs text-sky-400 hover:underline">
                        대상 타임라인 →
                      </Link>
                    }
                  >
                    <QueryView query={changes} isEmpty={(d) => d.total === 0} empty={<p className="text-sm text-slate-500">이전 스캔 대비 변화가 없습니다.</p>}>
                      {(d) => (
                        <ul className="grid gap-x-6 sm:grid-cols-2" data-testid="scan-changes">
                          {d.items.map((c) => (
                            <ChangeLine key={c.id} c={c} />
                          ))}
                        </ul>
                      )}
                    </QueryView>
                  </Card>
                )}
              </div>
              <div className="space-y-6">
                <Card title="잡 정보">
                  <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-2 text-sm">
                    <dt className="text-slate-500">대상</dt>
                    <dd className="font-mono text-slate-200">{scan.target_value}</dd>
                    <dt className="text-slate-500">프로파일</dt>
                    <dd>{scan.profile}</dd>
                    <dt className="text-slate-500">요청자</dt>
                    <dd>{scan.requested_by ?? "—"}</dd>
                    <dt className="text-slate-500">요청</dt>
                    <dd>{fmtDate(scan.created_at)}</dd>
                    <dt className="text-slate-500">시작</dt>
                    <dd>{fmtDate(scan.started_at)}</dd>
                    <dt className="text-slate-500">종료</dt>
                    <dd>{fmtDate(scan.finished_at)}</dd>
                    <dt className="text-slate-500">소요</dt>
                    <dd>{fmtDuration(scan.started_at, scan.finished_at)}</dd>
                  </dl>
                  {TERMINAL.has(status) && scan.target_value && (
                    <div className="mt-4 flex flex-wrap gap-2">
                      <Link to={`/assets?cidr=${encodeURIComponent(scan.target_value)}`} className="text-sm text-sky-400 hover:underline" data-testid="view-results">
                        결과 자산 보기 →
                      </Link>
                    </div>
                  )}
                </Card>
                {TERMINAL.has(status) && <ReportCard scan={scan} status={status} />}
                {Object.keys(stats).length > 0 && (
                  <Card title="통계">
                    <JsonView value={stats} />
                  </Card>
                )}
              </div>
            </div>
          );
        }}
      </QueryView>
    </>
  );
}

export default function Scans({ id }: { id?: string }) {
  if (id !== undefined && !/^\d+$/.test(id)) return <InlineError error={new Error("잘못된 스캔 ID")} />;
  if (id) return <ScanDetail id={Number(id)} />;
  return (
    <>
      <PageHeader title="Scans" description="스캔 잡과 실시간 진행률. 진행 중인 잡은 WebSocket으로 단계별 상태를 받습니다." />
      <ScanList />
    </>
  );
}
