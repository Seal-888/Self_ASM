import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { apiFetch, auth, type Health, type Principal } from "./api/client";

function StatusBadge({ ok, label }: { ok: boolean | undefined; label: string }) {
  const color = ok === undefined ? "bg-slate-600" : ok ? "bg-emerald-500" : "bg-rose-500";
  return (
    <span className="inline-flex items-center gap-2 text-sm text-slate-300">
      <span className={`h-2.5 w-2.5 rounded-full ${color}`} />
      {label}
    </span>
  );
}

function Login({ onLogin }: { onLogin: (token: string) => void }) {
  const [token, setToken] = useState("");
  return (
    <form
      className="mx-auto mt-24 max-w-sm space-y-4 rounded-xl border border-slate-800 bg-slate-900 p-6"
      onSubmit={(e) => {
        e.preventDefault();
        onLogin(token.trim());
      }}
    >
      <h2 className="text-lg font-semibold">관리자 토큰으로 로그인</h2>
      <input
        type="password"
        autoComplete="off"
        className="w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 text-sm outline-none focus:border-sky-500"
        placeholder="ADMIN_TOKEN"
        value={token}
        onChange={(e) => setToken(e.target.value)}
      />
      <button className="w-full rounded-md bg-sky-600 py-2 text-sm font-medium hover:bg-sky-500" type="submit">
        로그인
      </button>
    </form>
  );
}

export default function App() {
  const qc = useQueryClient();
  const [token, setToken] = useState<string | null>(auth.getToken());
  const [loginFailed, setLoginFailed] = useState(false);
  const health = useQuery({
    queryKey: ["healthz"],
    queryFn: () => apiFetch<Health>("/healthz"),
    refetchInterval: 15_000,
  });
  const me = useQuery({
    queryKey: ["me", token],
    queryFn: async () => {
      try {
        return await apiFetch<Principal>("/api/v1/me");
      } catch (e) {
        setToken(null); // apiFetch가 401이면 저장된 토큰도 지운다
        setLoginFailed(true);
        throw e;
      }
    },
    enabled: !!token,
    retry: false,
  });

  const loggedIn = !!token && me.isSuccess;

  return (
    <div className="min-h-screen">
      <header className="flex items-center justify-between border-b border-slate-800 px-6 py-4">
        <h1 className="text-xl font-semibold tracking-tight">AWS Attack Surface Management</h1>
        <div className="flex items-center gap-6">
          <StatusBadge ok={health.isPending ? undefined : health.isSuccess} label="API" />
          {loggedIn && (
            <button
              className="text-sm text-slate-400 hover:text-slate-100"
              onClick={() => {
                auth.clear();
                setToken(null);
                qc.removeQueries({ queryKey: ["me"] });
              }}
            >
              로그아웃 ({me.data?.subject})
            </button>
          )}
        </div>
      </header>

      {loggedIn ? (
        <main className="p-6">
          <p className="text-slate-400">
            뼈대 단계입니다. Phase 2에서 Overview, Targets, Scans, Assets, Findings 화면이 추가됩니다.
          </p>
        </main>
      ) : (
        <>
          <Login
            onLogin={(t) => {
              auth.setToken(t);
              setLoginFailed(false);
              setToken(t);
            }}
          />
          {loginFailed && <p className="mt-4 text-center text-sm text-rose-400">토큰이 올바르지 않습니다.</p>}
        </>
      )}
    </div>
  );
}
