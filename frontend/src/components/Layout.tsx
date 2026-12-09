import { useQuery } from "@tanstack/react-query";
import type { ReactNode } from "react";
import { ROLE_LABEL, useAuth, type Role } from "../auth";
import { Link, useLocation } from "../router";
import { cx } from "./ui";

type NavItem = { to: string; label: string; icon: string; min?: Role };

export const NAV: NavItem[] = [
  { to: "/", label: "Overview", icon: "◎" },
  { to: "/targets", label: "Targets", icon: "⌖" },
  { to: "/scans", label: "Scans", icon: "↻" },
  { to: "/assets", label: "Assets", icon: "▤" },
  { to: "/findings", label: "Findings", icon: "⚑" },
  { to: "/changes", label: "Changes", icon: "Δ" },
  { to: "/aws", label: "AWS", icon: "☁", min: "admin" },
  { to: "/settings", label: "Settings", icon: "⚙" },
  { to: "/admin/users", label: "Users & Teams", icon: "☺", min: "admin" },
  { to: "/admin/audit", label: "Audit Log", icon: "≡", min: "admin" },
];

function Health() {
  const q = useQuery({
    queryKey: ["readyz"],
    queryFn: async () => {
      const r = await fetch("/readyz");
      return (await r.json().catch(() => ({}))) as Record<string, string>;
    },
    refetchInterval: 30_000,
  });
  const checks = q.data ?? {};
  const ok = Object.keys(checks).length > 0 && Object.values(checks).every((v) => v === "ok");
  const color = q.isPending ? "bg-slate-500" : ok ? "bg-emerald-500" : "bg-rose-500";
  const detail = Object.entries(checks).map(([k, v]) => `${k}: ${v}`).join(", ");
  return (
    <span className="inline-flex items-center gap-2 text-xs text-slate-400" title={detail}>
      <span className={cx("h-2 w-2 rounded-full", color)} aria-hidden />
      {q.isPending ? "API 확인 중" : ok ? "API 정상" : "API 이상"}
    </span>
  );
}

export function Layout({ children }: { children: ReactNode }) {
  const { pathname } = useLocation();
  const { principal, logout, can } = useAuth();
  const role = principal?.role as Role | null | undefined;
  const active = (to: string) => (to === "/" ? pathname === "/" : pathname === to || pathname.startsWith(`${to}/`));
  return (
    <div className="flex min-h-screen">
      <aside className="sticky top-0 flex h-screen w-56 shrink-0 flex-col border-r border-slate-800 bg-slate-950">
        <div className="px-5 py-5">
          <p className="text-sm font-semibold tracking-tight text-slate-50">AWS ASM</p>
          <p className="text-xs text-slate-500">Attack Surface Management</p>
        </div>
        <nav className="flex-1 space-y-0.5 px-3" aria-label="주 메뉴">
          {NAV.filter((n) => !n.min || can(n.min)).map((n) => (
            <Link
              key={n.to}
              to={n.to}
              aria-current={active(n.to) ? "page" : undefined}
              className={cx(
                "flex items-center gap-3 rounded-md px-3 py-2 text-sm",
                active(n.to) ? "bg-slate-800 text-slate-50" : "text-slate-400 hover:bg-slate-900 hover:text-slate-100",
              )}
            >
              <span className="w-4 text-center text-slate-500" aria-hidden>
                {n.icon}
              </span>
              {n.label}
            </Link>
          ))}
        </nav>
        <div className="space-y-3 border-t border-slate-800 px-5 py-4">
          <Health />
          <div className="space-y-1 text-xs">
            <p className="truncate text-slate-300" title={principal?.subject}>
              {principal?.name || principal?.subject}
            </p>
            <p className="flex flex-wrap items-center gap-1 text-slate-500" data-testid="whoami">
              <span className="rounded bg-slate-800 px-1.5 py-0.5 text-slate-300">{role ? ROLE_LABEL[role] : "역할 없음"}</span>
              {principal?.auth_method === "break_glass" && <span className="rounded bg-amber-900/60 px-1.5 py-0.5 text-amber-200">비상 접근</span>}
              {principal?.teams?.map((t) => (
                <span key={t.id} className="rounded bg-slate-800/60 px-1.5 py-0.5">
                  {t.name}
                </span>
              ))}
            </p>
            <div className="flex justify-end">
              <button className="text-slate-400 hover:text-slate-100" onClick={logout}>
                로그아웃
              </button>
            </div>
          </div>
        </div>
      </aside>
      <main className="min-w-0 flex-1 px-8 py-7">{children}</main>
    </div>
  );
}
