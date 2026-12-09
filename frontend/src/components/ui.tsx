import type { UseQueryResult } from "@tanstack/react-query";
import { useEffect, useState, type ButtonHTMLAttributes, type InputHTMLAttributes, type ReactNode, type SelectHTMLAttributes } from "react";
import { errorMessage } from "../api/client";
import { downloadFile } from "../lib/download";
import { SEVERITY_COLOR, SEVERITY_LABEL, isSeverity } from "../lib/severity";

export function cx(...c: (string | false | null | undefined)[]) {
  return c.filter(Boolean).join(" ");
}

// ── 레이아웃 ──
export function PageHeader({ title, description, actions }: { title: string; description?: ReactNode; actions?: ReactNode }) {
  return (
    <div className="mb-6 flex flex-wrap items-end justify-between gap-4">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-slate-50">{title}</h1>
        {description && <p className="mt-1 text-sm text-slate-400">{description}</p>}
      </div>
      {actions && <div className="flex items-center gap-2">{actions}</div>}
    </div>
  );
}

export function Card({ title, actions, children, className }: { title?: ReactNode; actions?: ReactNode; children: ReactNode; className?: string }) {
  return (
    <section className={cx("rounded-xl border border-slate-800 bg-slate-900/70", className)}>
      {(title || actions) && (
        <header className="flex items-center justify-between gap-3 border-b border-slate-800 px-4 py-3">
          <h2 className="text-sm font-semibold text-slate-200">{title}</h2>
          {actions}
        </header>
      )}
      <div className="p-4">{children}</div>
    </section>
  );
}

// ── 폼 ──
type Variant = "primary" | "secondary" | "danger" | "ghost";
const VARIANT: Record<Variant, string> = {
  primary: "bg-sky-600 text-white hover:bg-sky-500 disabled:bg-sky-900 disabled:text-sky-300/60",
  secondary: "border border-slate-700 bg-slate-800 text-slate-100 hover:bg-slate-700 disabled:opacity-50",
  danger: "border border-rose-800/70 bg-rose-950/50 text-rose-200 hover:bg-rose-900/60 disabled:opacity-50",
  ghost: "text-slate-300 hover:bg-slate-800 hover:text-slate-50 disabled:opacity-50",
};

export function Button({ variant = "secondary", size = "md", busy, className, children, disabled, ...rest }:
  ButtonHTMLAttributes<HTMLButtonElement> & { variant?: Variant; size?: "sm" | "md"; busy?: boolean }) {
  return (
    <button
      className={cx(
        "inline-flex items-center justify-center gap-2 rounded-md font-medium transition-colors focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-sky-500 disabled:cursor-not-allowed",
        size === "sm" ? "px-2.5 py-1 text-xs" : "px-3.5 py-2 text-sm",
        VARIANT[variant],
        className,
      )}
      disabled={disabled || busy}
      {...rest}
    >
      {busy && <Spinner className="h-3.5 w-3.5" />}
      {children}
    </button>
  );
}

const fieldCls =
  "rounded-md border bg-slate-950 px-3 py-2 text-sm text-slate-100 placeholder:text-slate-600 outline-none focus:border-sky-500 aria-[invalid=true]:border-rose-600";

export function Input({ className, ...rest }: InputHTMLAttributes<HTMLInputElement>) {
  return <input className={cx(fieldCls, "border-slate-700", !/(^|\s)w-/.test(className ?? "") && "w-full", className)} {...rest} />;
}

export function Select({ className, children, ...rest }: SelectHTMLAttributes<HTMLSelectElement>) {
  return (
    <select className={cx(fieldCls, "border-slate-700", !/(^|\s)w-/.test(className ?? "") && "w-full", className)} {...rest}>
      {children}
    </select>
  );
}

export function Field({ label, htmlFor, error, hint, children }: { label: string; htmlFor: string; error?: string | null; hint?: ReactNode; children: ReactNode }) {
  return (
    <div className="space-y-1.5">
      <label htmlFor={htmlFor} className="block text-xs font-medium text-slate-300">
        {label}
      </label>
      {children}
      {error ? (
        <p id={`${htmlFor}-error`} role="alert" className="text-xs text-rose-400">
          {error}
        </p>
      ) : (
        hint && <p className="text-xs text-slate-500">{hint}</p>
      )}
    </div>
  );
}

export function Chip({ active, onClick, children, color }: { active: boolean; onClick: () => void; children: ReactNode; color?: string }) {
  return (
    <button
      type="button"
      aria-pressed={active}
      onClick={onClick}
      className={cx(
        "inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-xs font-medium transition-colors",
        active ? "border-slate-400 bg-slate-700 text-slate-50" : "border-slate-700 text-slate-400 hover:border-slate-500 hover:text-slate-200",
      )}
    >
      {color && <span className="h-2 w-2 rounded-full" style={{ backgroundColor: color }} aria-hidden />}
      {children}
    </button>
  );
}

/** 인증이 필요한 파일 내려받기 버튼 (CSV, PDF). 실패하면 버튼 옆에 사유를 보여준다. */
export function DownloadButton({ url, filename, children, size = "md", variant = "secondary" }: { url: string; filename: string; children: ReactNode; size?: "sm" | "md"; variant?: Variant }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  return (
    <span className="inline-flex items-center gap-2">
      {error != null && <span role="alert" className="max-w-xs text-xs text-rose-400">{errorMessage(error)}</span>}
      <Button
        size={size}
        variant={variant}
        busy={busy}
        onClick={async () => {
          setBusy(true);
          setError(null);
          try {
            await downloadFile(url, filename);
          } catch (e) {
            setError(e);
          } finally {
            setBusy(false);
          }
        }}
      >
        {children}
      </Button>
    </span>
  );
}

// ── 배지 ──
export function Badge({ children, className, title }: { children: ReactNode; className?: string; title?: string }) {
  return (
    <span title={title} className={cx("inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-xs font-medium whitespace-nowrap", className ?? "bg-slate-800 text-slate-300")}>
      {children}
    </span>
  );
}

/** 심각도는 색 + 텍스트를 항상 함께 표시한다 (색만으로 구분하지 않는다). */
export function SeverityBadge({ severity }: { severity: string | null | undefined }) {
  if (!isSeverity(severity)) return <span className="text-slate-500">—</span>;
  const color = SEVERITY_COLOR[severity];
  return (
    <span
      data-severity={severity}
      className="inline-flex items-center gap-1.5 rounded-full border px-2 py-0.5 text-xs font-semibold whitespace-nowrap text-slate-100"
      style={{ borderColor: color, backgroundColor: `${color}33` }}
    >
      <span className="h-2 w-2 rounded-full" style={{ backgroundColor: color }} aria-hidden />
      {SEVERITY_LABEL[severity]}
    </span>
  );
}

const SCAN_STATUS: Record<string, { cls: string; label: string }> = {
  queued: { cls: "bg-slate-700/60 text-slate-200", label: "대기" },
  running: { cls: "bg-sky-900/70 text-sky-200", label: "실행 중" },
  succeeded: { cls: "bg-emerald-900/60 text-emerald-200", label: "완료" },
  partial: { cls: "bg-amber-900/60 text-amber-200", label: "부분 완료" },
  failed: { cls: "bg-rose-900/60 text-rose-200", label: "실패" },
  cancelled: { cls: "bg-slate-800 text-slate-400", label: "취소됨" },
};

export function ScanStatusBadge({ status }: { status: string }) {
  const s = SCAN_STATUS[status] ?? { cls: "bg-slate-800 text-slate-300", label: status };
  return (
    <Badge className={s.cls}>
      {status === "running" && <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-sky-300" aria-hidden />}
      {s.label}
    </Badge>
  );
}

const FINDING_STATUS: Record<string, { cls: string; label: string }> = {
  open: { cls: "bg-rose-950/60 text-rose-200 border border-rose-900", label: "open" },
  fixed: { cls: "bg-emerald-950/60 text-emerald-200 border border-emerald-900", label: "fixed" },
  accepted: { cls: "bg-slate-800 text-slate-300 border border-slate-700", label: "accepted" },
};

export function FindingStatusBadge({ status }: { status: string }) {
  const s = FINDING_STATUS[status] ?? FINDING_STATUS.accepted;
  return <Badge className={s.cls}>{s.label}</Badge>;
}

// ── 상태 UI: 로딩 / 빈 상태 / 오류 ──
export function Spinner({ className }: { className?: string }) {
  return (
    <svg className={cx("animate-spin", className ?? "h-5 w-5")} viewBox="0 0 24 24" fill="none" aria-hidden>
      <circle cx="12" cy="12" r="10" stroke="currentColor" strokeOpacity="0.25" strokeWidth="3" />
      <path d="M22 12a10 10 0 0 0-10-10" stroke="currentColor" strokeWidth="3" strokeLinecap="round" />
    </svg>
  );
}

export function LoadingState({ label = "불러오는 중…" }: { label?: string }) {
  return (
    <div role="status" className="flex items-center justify-center gap-3 py-12 text-sm text-slate-400">
      <Spinner />
      {label}
    </div>
  );
}

export function EmptyState({ title, children, action }: { title: string; children?: ReactNode; action?: ReactNode }) {
  return (
    <div className="flex flex-col items-center justify-center gap-2 rounded-lg border border-dashed border-slate-800 px-6 py-10 text-center">
      <p className="text-sm font-medium text-slate-200">{title}</p>
      {children && <div className="max-w-md text-sm text-slate-400">{children}</div>}
      {action && <div className="mt-2">{action}</div>}
    </div>
  );
}

export function ErrorState({ error, onRetry }: { error: unknown; onRetry?: () => void }) {
  return (
    <div role="alert" className="flex flex-col items-center gap-3 rounded-lg border border-rose-900/70 bg-rose-950/30 px-6 py-8 text-center">
      <p className="text-sm font-medium text-rose-200">데이터를 불러오지 못했습니다</p>
      <p className="text-sm text-rose-300/80">{errorMessage(error)}</p>
      {onRetry && (
        <Button size="sm" onClick={onRetry}>
          다시 시도
        </Button>
      )}
    </div>
  );
}

export function InlineError({ error }: { error: unknown }) {
  if (!error) return null;
  return (
    <p role="alert" className="rounded-md border border-rose-900/70 bg-rose-950/40 px-3 py-2 text-sm text-rose-200">
      {errorMessage(error)}
    </p>
  );
}

/** 쿼리의 로딩/오류/빈 상태를 일관되게 처리한다. */
export function QueryView<T>({ query, isEmpty, empty, children, loadingLabel }: {
  query: UseQueryResult<T>;
  isEmpty?: (data: T) => boolean;
  empty?: ReactNode;
  loadingLabel?: string;
  children: (data: T) => ReactNode;
}) {
  if (query.isPending) return <LoadingState label={loadingLabel} />;
  if (query.isError) return <ErrorState error={query.error} onRetry={() => query.refetch()} />;
  if (isEmpty?.(query.data)) return <>{empty}</>;
  return <>{children(query.data)}</>;
}

// ── 테이블 ──
export const th = "px-3 py-2 text-left text-xs font-medium uppercase tracking-wide text-slate-400";
export const td = "px-3 py-2.5 text-sm text-slate-200 align-top";

export function Table({ children, className }: { children: ReactNode; className?: string }) {
  return (
    <div className={cx("overflow-x-auto", className)}>
      <table className="w-full border-collapse [&_tbody_tr]:border-t [&_tbody_tr]:border-slate-800">{children}</table>
    </div>
  );
}

export function Pagination({ total, limit, offset, onChange }: { total: number; limit: number; offset: number; onChange: (offset: number) => void }) {
  if (total <= limit) return null;
  const page = Math.floor(offset / limit) + 1;
  const pages = Math.ceil(total / limit);
  return (
    <div className="flex items-center justify-between border-t border-slate-800 pt-3 text-xs text-slate-400">
      <span>
        {offset + 1}–{Math.min(offset + limit, total)} / {total}
      </span>
      <div className="flex gap-2">
        <Button size="sm" disabled={page <= 1} onClick={() => onChange(Math.max(0, offset - limit))}>
          이전
        </Button>
        <Button size="sm" disabled={page >= pages} onClick={() => onChange(offset + limit)}>
          다음
        </Button>
      </div>
    </div>
  );
}

// ── 모달 ──
export function Modal({ title, onClose, children, footer, wide }: { title: ReactNode; onClose: () => void; children: ReactNode; footer?: ReactNode; wide?: boolean }) {
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);
  return (
    <div className="fixed inset-0 z-50 flex items-start justify-center overflow-y-auto bg-slate-950/80 p-4 pt-16 backdrop-blur-sm" onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
      <div role="dialog" aria-modal="true" aria-label={typeof title === "string" ? title : undefined}
        className={cx("w-full rounded-xl border border-slate-700 bg-slate-900 shadow-2xl", wide ? "max-w-3xl" : "max-w-lg")}>
        <header className="flex items-start justify-between gap-4 border-b border-slate-800 px-5 py-4">
          <h2 className="text-base font-semibold text-slate-50">{title}</h2>
          <button className="text-slate-400 hover:text-slate-100" onClick={onClose} aria-label="닫기">
            ✕
          </button>
        </header>
        <div className="max-h-[70vh] overflow-y-auto px-5 py-4">{children}</div>
        {footer && <footer className="flex justify-end gap-2 border-t border-slate-800 px-5 py-3">{footer}</footer>}
      </div>
    </div>
  );
}

export function JsonView({ value }: { value: unknown }) {
  return (
    <pre className="max-h-96 overflow-auto rounded-md border border-slate-800 bg-slate-950 p-3 font-mono text-xs leading-relaxed text-slate-300">
      {JSON.stringify(value, null, 2)}
    </pre>
  );
}

export function Stat({ label, value, hint }: { label: string; value: ReactNode; hint?: ReactNode }) {
  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900/70 px-4 py-4">
      <p className="text-xs font-medium text-slate-400">{label}</p>
      <p className="mt-1 text-3xl font-semibold tabular-nums text-slate-50">{value}</p>
      {hint && <p className="mt-1 text-xs text-slate-500">{hint}</p>}
    </div>
  );
}

export function RiskBar({ score }: { score: number }) {
  return (
    <div className="flex items-center gap-2" title={`위험 점수 ${score}/100`}>
      <span className="w-8 text-right text-sm tabular-nums text-slate-200">{score}</span>
      <div className="h-1.5 w-20 overflow-hidden rounded-full bg-slate-800">
        <div className="h-full rounded-full bg-slate-300" style={{ width: `${Math.max(score, score > 0 ? 4 : 0)}%` }} />
      </div>
    </div>
  );
}
