import { useEffect, useState } from "react";
import { ApiError, errorMessage } from "../api/client";
import { authProvider, useAuth } from "../auth";
import { Button, Field, Input, LoadingState } from "../components/ui";
import { navigate } from "../router";

function returnTo(): string {
  const p = window.location.pathname;
  return p === "/login" || p.startsWith("/auth/") ? "/" : p + window.location.search;
}

export default function Login() {
  const { login, error, checking } = useAuth();
  const cfg = authProvider.config;
  const [token, setToken] = useState("");
  const [showToken, setShowToken] = useState(!cfg.oidc_enabled);
  const [localError, setLocalError] = useState<string | null>(null);
  const [redirecting, setRedirecting] = useState(false);
  const disabled = error instanceof ApiError && error.status === 403;
  const shownError =
    localError ?? (disabled ? "비활성화된 계정입니다. 관리자에게 문의하세요." : error ? "로그인 정보가 올바르지 않습니다." : null);

  return (
    <div className="flex min-h-screen items-center justify-center px-4">
      <div className="w-full max-w-sm space-y-5 rounded-xl border border-slate-800 bg-slate-900 p-6 shadow-xl">
        <div>
          <h1 className="text-lg font-semibold text-slate-50">AWS ASM</h1>
          <p className="mt-1 text-sm text-slate-400">
            {cfg.oidc_enabled ? "조직 계정(SSO)으로 로그인합니다." : "SSO가 설정되지 않았습니다. 비상 접근 토큰으로 로그인합니다."}
          </p>
        </div>
        {shownError && !showToken && (
          <p role="alert" className="text-sm text-rose-400">
            {shownError}
          </p>
        )}
        {cfg.oidc_enabled && (
          <Button
            variant="primary"
            className="w-full"
            busy={redirecting}
            onClick={async () => {
              setLocalError(null);
              setRedirecting(true);
              try {
                await login(undefined, returnTo());
              } catch (err) {
                setRedirecting(false);
                setLocalError(errorMessage(err));
              }
            }}
          >
            SSO로 로그인
          </Button>
        )}
        {cfg.break_glass_enabled && cfg.oidc_enabled && !showToken && (
          <button type="button" className="w-full text-center text-xs text-slate-500 hover:text-slate-300" onClick={() => setShowToken(true)}>
            비상 접근 (break-glass 토큰)
          </button>
        )}
        {cfg.break_glass_enabled && showToken && (
          <form
            className="space-y-4 border-t border-slate-800 pt-4"
            onSubmit={async (e) => {
              e.preventDefault();
              setLocalError(null);
              try {
                await login(token);
              } catch (err) {
                setLocalError(errorMessage(err));
              }
            }}
          >
            <p className="text-xs text-amber-300/80">
              비상 접근은 IdP 장애 등에 대비한 관리자 전용 경로이며, 사용 기록이 감사 로그에 남습니다. 토큰은 이 탭의 세션에만 보관됩니다.
            </p>
            <Field label="비상 접근 토큰" htmlFor="token" error={shownError}>
              <Input
                id="token"
                name="token"
                type="password"
                autoComplete="off"
                autoFocus
                placeholder="ADMIN_TOKEN"
                value={token}
                aria-invalid={!!shownError}
                onChange={(e) => setToken(e.target.value)}
              />
            </Field>
            <Button type="submit" variant={cfg.oidc_enabled ? "secondary" : "primary"} className="w-full" busy={checking}>
              토큰으로 로그인
            </Button>
          </form>
        )}
        {!cfg.oidc_enabled && !cfg.break_glass_enabled && <p className="text-sm text-rose-400">사용 가능한 로그인 방식이 없습니다.</p>}
      </div>
    </div>
  );
}

/** IdP가 돌려보낸 /auth/callback?code=...&state=... 처리 */
export function AuthCallback() {
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    let done = false;
    authProvider
      .completeLogin()
      .then((to) => !done && navigate(to, { replace: true }))
      .catch((e) => !done && setError(errorMessage(e)));
    return () => {
      done = true;
    };
  }, []);
  if (!error) return <LoadingState label="로그인 처리 중…" />;
  return (
    <div className="flex min-h-screen items-center justify-center px-4">
      <div className="max-w-sm space-y-3 text-center">
        <p className="text-sm text-rose-400">로그인을 완료하지 못했습니다: {error}</p>
        <Button onClick={() => navigate("/", { replace: true })}>로그인 화면으로</Button>
      </div>
    </div>
  );
}

/** 로그인은 됐지만 역할이 아직 없는 사용자 (첫 로그인 직후) */
export function NoAccess() {
  const { principal, logout } = useAuth();
  return (
    <div className="flex min-h-screen items-center justify-center px-4">
      <div className="w-full max-w-md space-y-4 rounded-xl border border-slate-800 bg-slate-900 p-6">
        <h1 className="text-lg font-semibold text-slate-50">권한이 없습니다</h1>
        <p className="text-sm text-slate-300">
          <span className="font-medium text-slate-100">{principal?.subject}</span> 계정으로 로그인했지만 아직 역할이 지정되지 않았습니다. 관리자에게
          역할(조회자·운영자·관리자)과 팀 지정을 요청하세요.
        </p>
        <Button onClick={logout}>로그아웃</Button>
      </div>
    </div>
  );
}
