import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { api, unwrap } from "../api/client";
import type { AwsPortExposure, Certificate, HostDetail, Service } from "../api/types";
import { AwsCell, IpKindBadge, ResourceRef, TagList, typeLabel } from "../components/aws";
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
  const awsAccounts = useQuery({ queryKey: ["aws", "accounts"], queryFn: () => unwrap(api.GET("/api/v1/aws/accounts")) });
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
      <Select aria-label="AWS 연결" className="w-48" value={params.get("aws_account_pk") ? `acct:${params.get("aws_account_pk")}` : (params.get("aws") ?? "")}
        onChange={(e) => {
          const v = e.target.value;
          const next = new URLSearchParams(params);
          next.delete("aws");
          next.delete("aws_account_pk");
          next.delete("offset");
          if (v.startsWith("acct:")) next.set("aws_account_pk", v.slice(5));
          else if (v) next.set("aws", v);
          setParams(next);
        }}
      >
        <option value="">AWS 연결 무관</option>
        <option value="true">AWS 리소스만</option>
        <option value="false">AWS 외 호스트만</option>
        {awsAccounts.data?.items.map((a) => (
          <option key={a.id} value={`acct:${a.id}`}>
            계정 {a.name ?? a.account_id}
          </option>
        ))}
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
    aws: params.get("aws") ? params.get("aws") === "true" : undefined,
    aws_account_pk: params.get("aws_account_pk") ? Number(params.get("aws_account_pk")) : undefined,
    limit,
    offset,
  };
  const q = useQuery({ queryKey: ["hosts", query], queryFn: () => unwrap(api.GET("/api/v1/hosts", { params: { query } })) });
  const filtered = !!(query.ip || query.cidr || query.only_exposed || query.aws !== undefined || query.aws_account_pk);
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
                  <th className={th}>AWS</th>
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
                    <td className={td}>
                      <AwsCell refs={h.aws ?? []} />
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

const VERDICT: Record<string, { label: string; cls: string; hint: string }> = {
  confirmed: { label: "확인된 노출", cls: "bg-rose-950/70 text-rose-200 border border-rose-900", hint: "SG가 인터넷(0.0.0.0/0, ::/0)에 열었고 스캔에서도 열린 포트" },
  potential: { label: "잠재 노출", cls: "bg-amber-950/70 text-amber-200 border border-amber-900", hint: "SG는 인터넷에 열었지만 스캔에서 열린 것을 확인하지 못한 포트" },
};

function ExposureRow({ e }: { e: AwsPortExposure }) {
  const v = VERDICT[e.verdict];
  const rule = e.rules[0];
  const range = rule.from_port === 0 && rule.to_port === 65535 ? "전체 포트" : rule.from_port === rule.to_port ? String(rule.from_port) : `${rule.from_port}-${rule.to_port}`;
  return (
    <tr data-testid={`exposure-${e.port ?? "wide"}`}>
      <td className={`${td} font-mono`}>{e.port ?? range}</td>
      <td className={td}>
        <Badge className={v.cls} title={v.hint}>
          {v.label}
        </Badge>
      </td>
      <td className={`${td} text-xs text-slate-400`}>{e.scan_state === "open" ? "열림" : e.scan_state === "closed" ? "닫힘" : e.scan_state === "unverified" ? "확인 안 됨" : "—"}</td>
      <td className={`${td} font-mono text-xs text-slate-400`}>
        {/* EC2와 EIP처럼 같은 SG를 가진 리소스가 한 IP에 여러 개면 같은 규칙이 반복되므로 한 번만 표시 */}
        {[...new Map(e.rules.map((r) => [`${r.sg}-${r.protocol}-${r.from_port}-${r.to_port}`, r])).entries()].map(([key, r]) => (
          <div key={key}>
            {r.sg} {r.protocol === "-1" ? "all" : r.protocol}/{r.from_port === r.to_port ? r.from_port : `${r.from_port}-${r.to_port}`} ← {r.sources.join(", ")}
          </div>
        ))}
      </td>
    </tr>
  );
}

function AwsResources({ host: h }: { host: HostDetail }) {
  const refs = h.aws ?? [];
  const exposures = h.aws_exposures ?? [];
  return (
    <Card title="AWS 리소스" actions={<Link to={`/aws?q=${encodeURIComponent(refs[0]?.account_id ?? "")}`} className="text-xs text-sky-400 hover:underline">AWS 화면 →</Link>}>
      <div className="space-y-5">
        <Table>
          <thead>
            <tr>
              <th className={th}>유형</th>
              <th className={th}>이름 / ARN</th>
              <th className={th}>계정</th>
              <th className={th}>리전</th>
              <th className={th}>IP 구분</th>
              <th className={th}>태그</th>
            </tr>
          </thead>
          <tbody>
            {refs.map((r) => (
              <tr key={r.id} data-testid={`host-aws-${r.resource_type}`}>
                <td className={td}>
                  <Badge className="bg-amber-950/70 text-amber-200 border border-amber-900/70">{typeLabel(r.resource_type)}</Badge>
                </td>
                <td className={`${td} max-w-md`}>
                  <div>{r.name ?? <span className="text-slate-500">—</span>}</div>
                  <div className="break-all font-mono text-[11px] text-slate-500">{r.arn}</div>
                </td>
                <td className={`${td} font-mono text-xs`}>
                  {r.account_id}
                  {r.account_name && <div className="text-slate-500">{r.account_name}</div>}
                </td>
                <td className={`${td} font-mono text-xs`}>{r.region}</td>
                <td className={td}>
                  <IpKindBadge kind={r.ip_kind} />
                </td>
                <td className={td}>
                  <TagList tags={r.tags} max={6} />
                </td>
              </tr>
            ))}
          </tbody>
        </Table>
        <div>
          <h3 className="mb-2 text-xs font-semibold uppercase tracking-wide text-slate-400">Security Group 인터넷 개방 × 스캔 결과</h3>
          {exposures.length === 0 ? (
            <p className="text-sm text-slate-500">인터넷(0.0.0.0/0, ::/0)에 열린 TCP 인바운드 규칙이 없습니다.</p>
          ) : (
            <Table>
              <thead>
                <tr>
                  <th className={th}>포트</th>
                  <th className={th}>판정</th>
                  <th className={th}>스캔</th>
                  <th className={th}>SG 규칙</th>
                </tr>
              </thead>
              <tbody>
                {exposures.map((e, i) => (
                  <ExposureRow key={`${e.port}-${i}`} e={e} />
                ))}
              </tbody>
            </Table>
          )}
        </div>
      </div>
    </Card>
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
      {(h.aws?.length ?? 0) > 0 && <AwsResources host={h} />}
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
                  <td className={td}>
                    {f.source}
                    {f.resource && <ResourceRef resource={f.resource} className="mt-1 max-w-[14rem]" />}
                  </td>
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
  const filtered = ["ip", "cidr", "only_exposed", "aws", "aws_account_pk"].some((k) => params.has(k));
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
