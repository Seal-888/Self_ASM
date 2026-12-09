import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { api, unwrap } from "../api/client";
import type { Certificate, HostDetail, Service } from "../api/types";
import {
  Badge,
  Button,
  Card,
  DownloadButton,
  EmptyState,
  FindingStatusBadge,
  Input,
  PageHeader,
  Pagination,
  QueryView,
  RiskBar,
  SeverityBadge,
  Select,
  Stat,
  Table,
  cx,
  td,
  th,
} from "../components/ui";
import { exportQuery } from "../lib/download";
import { daysUntil, fmtDate, fmtRelative } from "../lib/format";
import { parseNet } from "../lib/target";
import { Link, navigate, useSearchParams } from "../router";

type HostSort = "risk" | "ip" | "last_seen";

function HostFilters() {
  const [params, setParams] = useSearchParams();
  const [text, setText] = useState(params.get("cidr") ?? params.get("ip") ?? "");
  const parsed = text.trim() ? parseNet(text) : null;
  const apply = () => {
    const next = new URLSearchParams(params);
    next.delete("ip");
    next.delete("cidr");
    next.delete("offset");
    if (parsed?.ok) next.set(text.includes("/") ? "cidr" : "ip", text.trim());
    setParams(next);
  };
  const set = (k: string, v: string | null) => {
    const next = new URLSearchParams(params);
    if (v) next.set(k, v);
    else next.delete(k);
    next.delete("offset");
    setParams(next);
  };
  return (
    <form
      className="flex flex-wrap items-center gap-3"
      onSubmit={(e) => {
        e.preventDefault();
        apply();
      }}
    >
      <div className="w-64">
        <Input
          aria-label="IP 또는 CIDR 필터"
          placeholder="IP 또는 CIDR (예: 203.0.113.0/24)"
          className="font-mono"
          value={text}
          aria-invalid={parsed !== null && !parsed.ok}
          title={parsed && !parsed.ok ? parsed.message : undefined}
          onChange={(e) => setText(e.target.value)}
        />
      </div>
      <Button type="submit" size="md" disabled={parsed !== null && !parsed.ok}>
        필터
      </Button>
      {(params.get("ip") || params.get("cidr")) && (
        <Button
          type="button"
          variant="ghost"
          onClick={() => {
            setText("");
            const next = new URLSearchParams(params);
            next.delete("ip");
            next.delete("cidr");
            setParams(next);
          }}
        >
          초기화
        </Button>
      )}
      <label className="flex items-center gap-2 text-sm text-slate-300">
        <input type="checkbox" className="accent-sky-500" checked={params.get("only_exposed") === "1"} onChange={(e) => set("only_exposed", e.target.checked ? "1" : null)} />
        열린 포트가 있는 호스트만
      </label>
      <Select aria-label="정렬" className="w-40" value={params.get("sort") ?? "risk"} onChange={(e) => set("sort", e.target.value === "risk" ? null : e.target.value)}>
        <option value="risk">위험 점수순</option>
        <option value="ip">IP순</option>
        <option value="last_seen">최근 확인순</option>
      </Select>
    </form>
  );
}

function HostList() {
  const [params, setParams] = useSearchParams();
  const offset = Number(params.get("offset") ?? 0);
  const limit = 50;
  const query = {
    ip: params.get("ip") ?? undefined,
    cidr: params.get("cidr") ?? undefined,
    only_exposed: params.get("only_exposed") === "1",
    sort: (params.get("sort") ?? "risk") as HostSort,
    limit,
    offset,
  };
  const q = useQuery({ queryKey: ["hosts", query], queryFn: () => unwrap(api.GET("/api/v1/hosts", { params: { query } })) });
  const filtered = !!(query.ip || query.cidr || query.only_exposed);
  return (
    <Card title="호스트" actions={q.data && <span className="text-xs text-slate-500">{q.data.total}개</span>}>
      <div className="mb-4">
        <HostFilters />
      </div>
      <QueryView
        query={q}
        isEmpty={(d) => d.total === 0}
        empty={
          filtered ? (
            <EmptyState title="조건에 맞는 호스트가 없습니다">필터를 바꾸거나 초기화하세요.</EmptyState>
          ) : (
            <EmptyState title="아직 발견된 자산이 없습니다" action={<Link to="/targets" className="text-sm text-sky-400 hover:underline">대상 스캔하기 →</Link>}>
              스캔에서 열린 포트가 확인된 호스트가 여기에 표시됩니다.
            </EmptyState>
          )
        }
      >
        {(d) => (
          <>
            <Table>
              <thead>
                <tr>
                  <th className={th}>IP</th>
                  <th className={th}>위험 점수</th>
                  <th className={th}>최고 심각도</th>
                  <th className={th}>열린 포트</th>
                  <th className={th}>Open Finding</th>
                  <th className={th}>처음 발견</th>
                  <th className={th}>마지막 확인</th>
                </tr>
              </thead>
              <tbody>
                {d.items.map((h) => (
                  <tr key={h.id} className="cursor-pointer hover:bg-slate-800/40" onClick={() => navigate(`/assets/${h.id}`)} data-testid={`host-row-${h.ip}`}>
                    <td className={td}>
                      <Link to={`/assets/${h.id}`} className="font-mono text-sky-300 hover:underline" onClick={(e) => e.stopPropagation()}>
                        {h.ip}
                      </Link>
                      {h.reverse_dns && <div className="text-xs text-slate-500">{h.reverse_dns}</div>}
                    </td>
                    <td className={td}>
                      <RiskBar score={h.risk_score} />
                    </td>
                    <td className={td}>
                      <SeverityBadge severity={h.max_severity} />
                    </td>
                    <td className={`${td} tabular-nums`}>{h.open_ports}</td>
                    <td className={`${td} tabular-nums`}>{h.open_findings}</td>
                    <td className={`${td} text-slate-400`}>{fmtDate(h.first_seen)}</td>
                    <td className={`${td} text-slate-400`}>{fmtRelative(h.last_seen)}</td>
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

function ServicesTable({ services }: { services: Service[] }) {
  if (services.length === 0) return <EmptyState title="열린 포트가 없습니다" />;
  return (
    <Table>
      <thead>
        <tr>
          <th className={th}>포트</th>
          <th className={th}>서비스</th>
          <th className={th}>제품 / 버전</th>
          <th className={th}>TLS</th>
          <th className={th}>상태</th>
          <th className={th}>마지막 확인</th>
        </tr>
      </thead>
      <tbody>
        {services.map((s) => (
          <tr key={s.id} data-testid={`service-${s.port}`}>
            <td className={`${td} font-mono`}>
              {s.port}/{s.protocol}
            </td>
            <td className={td}>{s.service ?? <span className="text-slate-500">unknown</span>}</td>
            <td className={td}>{[s.product, s.version].filter(Boolean).join(" ") || <span className="text-slate-500">—</span>}</td>
            <td className={td}>{s.tunnel === "ssl" ? <Badge className="bg-emerald-950 text-emerald-300">ssl</Badge> : <span className="text-slate-500">—</span>}</td>
            <td className={td}>
              <Badge className={s.state === "open" ? "bg-sky-950 text-sky-300" : "bg-slate-800 text-slate-400"}>{s.state}</Badge>
            </td>
            <td className={`${td} text-slate-400`}>{fmtRelative(s.last_seen)}</td>
          </tr>
        ))}
      </tbody>
    </Table>
  );
}

function WebEndpoints({ services }: { services: Service[] }) {
  const eps = services.flatMap((s) => s.web_endpoints.map((e) => ({ ...e, port: s.port })));
  if (eps.length === 0) return <EmptyState title="웹 엔드포인트가 없습니다" />;
  return (
    <Table>
      <thead>
        <tr>
          <th className={th}>URL</th>
          <th className={th}>상태 코드</th>
          <th className={th}>제목</th>
          <th className={th}>서버 / 기술</th>
        </tr>
      </thead>
      <tbody>
        {eps.map((e) => (
          <tr key={e.id}>
            <td className={`${td} font-mono text-xs`}>{e.url}</td>
            <td className={`${td} tabular-nums`}>{e.status_code ?? "—"}</td>
            <td className={`${td} max-w-xs truncate`} title={e.title ?? undefined}>
              {e.title ?? <span className="text-slate-500">—</span>}
            </td>
            <td className={td}>
              <div>{e.server ?? <span className="text-slate-500">—</span>}</div>
              {e.technologies.length > 0 && (
                <div className="mt-1 flex flex-wrap gap-1">
                  {e.technologies.map((t) => (
                    <span key={t} className="rounded bg-slate-800 px-1.5 py-0.5 text-xs text-slate-400">
                      {t}
                    </span>
                  ))}
                </div>
              )}
            </td>
          </tr>
        ))}
      </tbody>
    </Table>
  );
}

function CertCard({ cert, port }: { cert: Certificate; port: number }) {
  const days = daysUntil(cert.not_after);
  const expiry = cert.expired ? (
    <Badge className="bg-rose-950 text-rose-300">만료됨</Badge>
  ) : days !== null && days <= 30 ? (
    <Badge className="bg-amber-950 text-amber-300">{days}일 남음</Badge>
  ) : (
    <Badge className="bg-emerald-950 text-emerald-300">{days ?? "?"}일 남음</Badge>
  );
  return (
    <div className="rounded-lg border border-slate-800 p-4" data-testid={`cert-${port}`}>
      <div className="mb-3 flex flex-wrap items-center gap-2">
        <span className="font-mono text-sm text-slate-200">:{port}</span>
        {expiry}
        {cert.self_signed && <Badge className="bg-amber-950 text-amber-300">자체 서명</Badge>}
      </div>
      <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1.5 text-sm">
        <dt className="text-slate-500">Subject</dt>
        <dd className="break-all">{cert.subject ?? "—"}</dd>
        <dt className="text-slate-500">Issuer</dt>
        <dd className="break-all">{cert.issuer ?? "—"}</dd>
        <dt className="text-slate-500">SAN</dt>
        <dd className="break-all">{cert.sans.length ? cert.sans.join(", ") : "—"}</dd>
        <dt className="text-slate-500">유효 기간</dt>
        <dd>
          {fmtDate(cert.not_before)} ~ {fmtDate(cert.not_after)}
        </dd>
        <dt className="text-slate-500">TLS 버전</dt>
        <dd className="flex flex-wrap gap-1">
          {cert.tls_versions.map((v) => (
            <Badge key={v} className={/tls10|tls11|ssl/i.test(v) ? "bg-amber-950 text-amber-300" : "bg-slate-800 text-slate-300"}>
              {v}
            </Badge>
          ))}
        </dd>
        <dt className="text-slate-500">SHA-256</dt>
        <dd className="break-all font-mono text-xs text-slate-400">{cert.fingerprint_sha256}</dd>
      </dl>
    </div>
  );
}

function HostView({ id }: { id: number }) {
  const [includeClosed, setIncludeClosed] = useState(false);
  const q = useQuery({
    queryKey: ["hosts", "detail", id, includeClosed],
    queryFn: () => unwrap(api.GET("/api/v1/hosts/{host_id}", { params: { path: { host_id: id }, query: { include_closed: includeClosed } } })),
  });
  return (
    <>
      <PageHeader title={q.data ? q.data.ip : `호스트 #${id}`} description={<Link to="/assets" className="text-sky-400 hover:underline">← 자산 목록</Link>} />
      <QueryView query={q}>{(h) => <HostBody host={h} includeClosed={includeClosed} setIncludeClosed={setIncludeClosed} />}</QueryView>
    </>
  );
}

function HostBody({ host: h, includeClosed, setIncludeClosed }: { host: HostDetail; includeClosed: boolean; setIncludeClosed: (v: boolean) => void }) {
  const certs = h.services.flatMap((s) => s.certificates.map((c) => ({ cert: c, port: s.port })));
  return (
    <div className="space-y-6">
      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        <Stat label="위험 점수" value={h.risk_score} hint="open Finding 심각도 가중합 (최대 100)" />
        <Stat label="최고 심각도" value={<SeverityBadge severity={h.max_severity} />} />
        <Stat label="열린 포트" value={h.open_ports} />
        <Stat label="Open Finding" value={h.open_findings} hint={`처음 발견 ${fmtDate(h.first_seen)}`} />
      </div>
      <Card
        title="포트 / 서비스"
        actions={
          <label className="flex items-center gap-2 text-xs text-slate-400">
            <input type="checkbox" className="accent-sky-500" checked={includeClosed} onChange={(e) => setIncludeClosed(e.target.checked)} />
            닫힌 포트 포함
          </label>
        }
      >
        <ServicesTable services={h.services} />
      </Card>
      <Card title="웹 엔드포인트">
        <WebEndpoints services={h.services} />
      </Card>
      <Card title="인증서">
        {certs.length === 0 ? (
          <EmptyState title="수집된 인증서가 없습니다" />
        ) : (
          <div className="grid gap-4 lg:grid-cols-2">
            {certs.map(({ cert, port }) => (
              <CertCard key={cert.id} cert={cert} port={port} />
            ))}
          </div>
        )}
      </Card>
      <Card title="관련 Finding" actions={h.findings.length > 0 && <Link to={`/findings?host_id=${h.id}`} className="text-xs text-sky-400 hover:underline">Findings에서 관리 →</Link>}>
        {h.findings.length === 0 ? (
          <EmptyState title="이 호스트에는 Finding이 없습니다" />
        ) : (
          <Table>
            <thead>
              <tr>
                <th className={th}>심각도</th>
                <th className={th}>제목</th>
                <th className={th}>포트</th>
                <th className={th}>소스</th>
                <th className={th}>상태</th>
                <th className={th}>마지막 확인</th>
              </tr>
            </thead>
            <tbody>
              {h.findings.map((f) => (
                <tr key={f.id} className={cx(f.status !== "open" && "opacity-60")}>
                  <td className={td}>
                    <SeverityBadge severity={f.severity} />
                  </td>
                  <td className={td}>
                    <Link to={`/findings?host_id=${h.id}&open=${f.id}`} className="hover:underline">
                      {f.title}
                    </Link>
                    <div className="font-mono text-xs text-slate-500">{f.rule_id}</div>
                  </td>
                  <td className={`${td} font-mono`}>{f.port ?? "—"}</td>
                  <td className={td}>{f.source}</td>
                  <td className={td}>
                    <FindingStatusBadge status={f.status} />
                  </td>
                  <td className={`${td} text-slate-400`}>{fmtRelative(f.last_seen)}</td>
                </tr>
              ))}
            </tbody>
          </Table>
        )}
      </Card>
    </div>
  );
}

function AssetExport() {
  const [params] = useSearchParams();
  const filtered = ["ip", "cidr", "only_exposed"].some((k) => params.has(k));
  return (
    <DownloadButton url={`/api/v1/export/hosts.csv${exportQuery(params)}`} filename="hosts.csv">
      CSV 내보내기{filtered ? " (필터 적용)" : ""}
    </DownloadButton>
  );
}

export default function Assets({ id }: { id?: string }) {
  if (id !== undefined) {
    if (!/^\d+$/.test(id)) return <EmptyState title="잘못된 호스트 ID" />;
    return <HostView id={Number(id)} />;
  }
  return (
    <>
      <PageHeader title="Assets" description="스캔으로 발견된 호스트. 행을 누르면 포트·웹·인증서·Finding 상세를 봅니다." actions={<AssetExport />} />
      <HostList />
    </>
  );
}
