import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useAuth } from "../auth";
import { useEffect, useState } from "react";
import { api, unwrap } from "../api/client";
import type { Finding, FindingStatus } from "../api/types";
import {
  Button,
  Card,
  Chip,
  DownloadButton,
  EmptyState,
  Field,
  FindingStatusBadge,
  InlineError,
  Input,
  JsonView,
  Modal,
  PageHeader,
  Pagination,
  QueryView,
  SeverityBadge,
  Table,
  cx,
  td,
  th,
} from "../components/ui";
import { exportQuery } from "../lib/download";
import { fmtDate, fmtRelative } from "../lib/format";
import { SEVERITIES, SEVERITY_COLOR, SEVERITY_LABEL } from "../lib/severity";
import { ResourceRef } from "../components/aws";
import { Link, useSearchParams } from "../router";

const STATUSES: FindingStatus[] = ["open", "fixed", "accepted"];
const SOURCES = ["rule", "nuclei", "tlsx", "aws", "prowler"];
type SortKey = "severity" | "last_seen" | "first_seen" | "ip";

function Filters() {
  const [params, setParams] = useSearchParams();
  const [text, setText] = useState(params.get("q") ?? "");
  const [ip, setIp] = useState(params.get("ip") ?? "");
  const toggle = (key: string, value: string) => {
    const next = new URLSearchParams(params);
    const cur = next.getAll(key);
    next.delete(key);
    for (const v of cur.includes(value) ? cur.filter((x) => x !== value) : [...cur, value]) next.append(key, v);
    next.delete("offset");
    setParams(next);
  };
  const setOne = (key: string, value: string) => {
    const next = new URLSearchParams(params);
    if (value) next.set(key, value);
    else next.delete(key);
    next.delete("offset");
    setParams(next);
  };
  const hostId = params.get("host_id");
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        <span className="w-14 text-xs text-slate-500">심각도</span>
        {SEVERITIES.map((s) => (
          <Chip key={s} active={params.getAll("severity").includes(s)} onClick={() => toggle("severity", s)} color={SEVERITY_COLOR[s]}>
            {SEVERITY_LABEL[s]}
          </Chip>
        ))}
      </div>
      <div className="flex flex-wrap items-center gap-2">
        <span className="w-14 text-xs text-slate-500">상태</span>
        {STATUSES.map((s) => (
          <Chip key={s} active={params.getAll("status").includes(s)} onClick={() => toggle("status", s)}>
            {s}
          </Chip>
        ))}
        <span className="ml-4 w-10 text-xs text-slate-500">소스</span>
        {SOURCES.map((s) => (
          <Chip key={s} active={params.getAll("source").includes(s)} onClick={() => toggle("source", s)}>
            {s}
          </Chip>
        ))}
      </div>
      <form
        className="flex flex-wrap items-center gap-2"
        onSubmit={(e) => {
          e.preventDefault();
          const next = new URLSearchParams(params);
          for (const [k, v] of [["q", text.trim()], ["ip", ip.trim()]]) {
            if (v) next.set(k, v);
            else next.delete(k);
          }
          next.delete("offset");
          setParams(next);
        }}
      >
        <Input aria-label="제목 검색" className="w-64" placeholder="제목 검색" value={text} onChange={(e) => setText(e.target.value)} />
        <Input aria-label="호스트 IP" className="w-44 font-mono" placeholder="호스트 IP" value={ip} onChange={(e) => setIp(e.target.value)} />
        <Button type="submit">검색</Button>
        {hostId && (
          <span className="inline-flex items-center gap-2 rounded-full bg-slate-800 px-3 py-1 text-xs text-slate-300">
            호스트 #{hostId}
            <button type="button" aria-label="호스트 필터 해제" className="text-slate-500 hover:text-slate-100" onClick={() => setOne("host_id", "")}>
              ✕
            </button>
          </span>
        )}
        {params.toString() && (
          <Button
            type="button"
            variant="ghost"
            onClick={() => {
              setText("");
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

function SortHeader({ k, children }: { k: SortKey; children: React.ReactNode }) {
  const [params, setParams] = useSearchParams();
  const sort = (params.get("sort") ?? "severity") as SortKey;
  const order = params.get("order") ?? "desc";
  const active = sort === k;
  return (
    <th className={th} aria-sort={active ? (order === "asc" ? "ascending" : "descending") : undefined}>
      <button
        type="button"
        className={cx("inline-flex items-center gap-1 uppercase", active ? "text-slate-100" : "hover:text-slate-200")}
        onClick={() => {
          const next = new URLSearchParams(params);
          next.set("sort", k);
          next.set("order", active && order === "desc" ? "asc" : "desc");
          setParams(next);
        }}
      >
        {children}
        <span aria-hidden className="text-[10px]">{active ? (order === "asc" ? "▲" : "▼") : "↕"}</span>
      </button>
    </th>
  );
}

function FindingModal({ finding, onClose }: { finding: Finding; onClose: () => void }) {
  const qc = useQueryClient();
  const canEdit = useAuth().can("operator");
  const [status, setStatus] = useState<FindingStatus>(finding.status as FindingStatus);
  const [note, setNote] = useState(finding.status_note ?? "");
  const patch = useMutation({
    mutationFn: () =>
      unwrap(api.PATCH("/api/v1/findings/{finding_id}", { params: { path: { finding_id: finding.id } }, body: { status, note: note.trim() || null } })),
    onSuccess: () => {
      for (const key of [["findings"], ["hosts"], ["overview"]]) qc.invalidateQueries({ queryKey: key });
      onClose();
    },
  });
  const dirty = status !== finding.status || (note.trim() || null) !== (finding.status_note ?? null);
  return (
    <Modal
      wide
      title={finding.title}
      onClose={onClose}
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            닫기
          </Button>
          {canEdit && (
            <Button variant="primary" busy={patch.isPending} disabled={!dirty} onClick={() => patch.mutate()}>
              상태 저장
            </Button>
          )}
        </>
      }
    >
      <div className="space-y-5">
        <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-2 text-sm">
          <dt className="text-slate-500">심각도</dt>
          <dd>
            <SeverityBadge severity={finding.severity} />
          </dd>
          <dt className="text-slate-500">호스트</dt>
          <dd className="font-mono">
            {finding.host_id != null ? (
              <Link to={`/assets/${finding.host_id}`} className="text-sky-300 hover:underline">
                {finding.ip}
                {finding.port ? `:${finding.port}` : ""}
              </Link>
            ) : (
              <span className="font-sans text-slate-500">— (AWS 리소스 점검 결과)</span>
            )}
          </dd>
          {finding.resource && (
            <>
              <dt className="text-slate-500">AWS 리소스</dt>
              <dd>
                <ResourceRef resource={finding.resource} />
                <div className="mt-1 break-all font-mono text-[11px] text-slate-500">{finding.resource.arn}</div>
              </dd>
            </>
          )}
          <dt className="text-slate-500">규칙 / 소스</dt>
          <dd className="font-mono text-xs">
            {finding.rule_id} · {finding.source}
          </dd>
          <dt className="text-slate-500">발견</dt>
          <dd>
            {fmtDate(finding.first_seen)} (마지막 {fmtRelative(finding.last_seen)})
          </dd>
        </dl>

        {!canEdit && (
          <p className="text-sm text-slate-400">
            상태: <FindingStatusBadge status={finding.status} />
            {finding.status_note && <span className="ml-2 text-slate-500">— {finding.status_note}</span>}
            <span className="ml-2 text-xs text-slate-500">(상태 변경은 운영자 이상)</span>
          </p>
        )}
        <fieldset className={cx("space-y-3 rounded-lg border border-slate-800 p-4", !canEdit && "hidden")}>
          <legend className="px-1 text-xs font-medium text-slate-300">상태 변경</legend>
          <div className="flex gap-2" role="radiogroup" aria-label="상태">
            {STATUSES.map((s) => (
              <label key={s} className={cx("cursor-pointer rounded-md border px-3 py-1.5 text-sm", status === s ? "border-sky-500 bg-sky-950/50 text-sky-100" : "border-slate-700 text-slate-300 hover:border-slate-500")}>
                <input type="radio" name="status" value={s} className="sr-only" checked={status === s} onChange={() => setStatus(s)} />
                {s}
              </label>
            ))}
          </div>
          <p className="text-xs text-slate-500">
            fixed: 조치 완료 (다음 스캔에서 다시 발견되면 자동으로 open) · accepted: 위험 수용 (다시 발견돼도 유지)
          </p>
          <Field label="메모" htmlFor="finding-note">
            <textarea
              id="finding-note"
              rows={3}
              maxLength={2000}
              className="w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 outline-none focus:border-sky-500"
              placeholder="조치 내용, 위험 수용 근거 등"
              value={note}
              onChange={(e) => setNote(e.target.value)}
            />
          </Field>
          <InlineError error={patch.error} />
        </fieldset>

        <div>
          <h3 className="mb-2 text-xs font-medium text-slate-300">증거 (evidence)</h3>
          <JsonView value={finding.evidence} />
        </div>
      </div>
    </Modal>
  );
}

export default function Findings() {
  const [params, setParams] = useSearchParams();
  const offset = Number(params.get("offset") ?? 0);
  const limit = 50;
  const hostId = params.get("host_id");
  const query = {
    severity: params.getAll("severity"),
    status: params.getAll("status"),
    source: params.getAll("source"),
    host_id: hostId && /^\d+$/.test(hostId) ? Number(hostId) : undefined,
    ip: params.get("ip") ?? undefined,
    q: params.get("q") ?? undefined,
    sort: (params.get("sort") ?? "severity") as SortKey,
    order: (params.get("order") ?? "desc") as "asc" | "desc",
    limit,
    offset,
  };
  const q = useQuery({ queryKey: ["findings", query], queryFn: () => unwrap(api.GET("/api/v1/findings", { params: { query } })) });
  const openId = Number(params.get("open") ?? 0);
  const [selected, setSelected] = useState<Finding | null>(null);
  useEffect(() => {
    if (openId && q.data) setSelected(q.data.items.find((f) => f.id === openId) ?? null);
  }, [openId, q.data]);
  const close = () => {
    setSelected(null);
    if (params.has("open")) {
      const next = new URLSearchParams(params);
      next.delete("open");
      setParams(next);
    }
  };
  const filtered = [...params.keys()].some((k) => !["sort", "order", "offset", "open"].includes(k));

  return (
    <>
      <PageHeader
        title="Findings"
        description="규칙 엔진·nuclei·tlsx가 찾은 문제. 행을 눌러 증거를 보고 상태를 바꿉니다."
        actions={
          <DownloadButton url={`/api/v1/export/findings.csv${exportQuery(params)}`} filename="findings.csv">
            CSV 내보내기{filtered ? " (필터 적용)" : ""}
          </DownloadButton>
        }
      />
      <Card title="필터" className="mb-6">
        <Filters />
      </Card>
      <Card title="Finding 목록" actions={q.data && <span className="text-xs text-slate-500">{q.data.total}건</span>}>
        <QueryView
          query={q}
          isEmpty={(d) => d.total === 0}
          empty={
            filtered ? (
              <EmptyState title="조건에 맞는 Finding이 없습니다">필터를 바꾸거나 초기화하세요.</EmptyState>
            ) : (
              <EmptyState title="아직 Finding이 없습니다">스캔이 완료되면 규칙 엔진과 nuclei 결과가 여기에 쌓입니다.</EmptyState>
            )
          }
        >
          {(d) => (
            <>
              <Table>
                <thead>
                  <tr>
                    <SortHeader k="severity">심각도</SortHeader>
                    <th className={th}>제목</th>
                    <SortHeader k="ip">호스트</SortHeader>
                    <th className={th}>소스</th>
                    <th className={th}>상태</th>
                    <SortHeader k="first_seen">처음 발견</SortHeader>
                    <SortHeader k="last_seen">마지막 확인</SortHeader>
                  </tr>
                </thead>
                <tbody>
                  {d.items.map((f) => (
                    <tr key={f.id} className={cx("cursor-pointer hover:bg-slate-800/40", f.status !== "open" && "opacity-70")} onClick={() => setSelected(f)} data-testid={`finding-row-${f.rule_id}`}>
                      <td className={td}>
                        <SeverityBadge severity={f.severity} />
                      </td>
                      <td className={td}>
                        <div className="text-slate-100">{f.title}</div>
                        <div className="font-mono text-xs text-slate-500">{f.rule_id}</div>
                        {f.status_note && <div className="mt-1 text-xs italic text-slate-400">“{f.status_note}”</div>}
                      </td>
                      <td className={`${td} font-mono`}>
                        {f.ip ? (
                          <>
                            {f.ip}
                            {f.port ? `:${f.port}` : ""}
                          </>
                        ) : (
                          !f.resource && <span className="text-slate-500">—</span>
                        )}
                        {f.resource && <ResourceRef resource={f.resource} className={cx("max-w-[16rem] font-sans", f.ip && "mt-1")} />}
                      </td>
                      <td className={td}>{f.source}</td>
                      <td className={td}>
                        <FindingStatusBadge status={f.status} />
                      </td>
                      <td className={`${td} text-slate-400`}>{fmtDate(f.first_seen)}</td>
                      <td className={`${td} text-slate-400`}>{fmtRelative(f.last_seen)}</td>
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
      {selected && <FindingModal key={selected.id} finding={selected} onClose={close} />}
    </>
  );
}
