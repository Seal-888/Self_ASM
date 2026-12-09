import { useState } from "react";
import { errorMessage } from "../api/client";
import { useAuth } from "../auth";
import { Button, Field, Input } from "../components/ui";

export default function Login() {
  const { login, error, checking } = useAuth();
  const [token, setToken] = useState("");
  const [localError, setLocalError] = useState<string | null>(null);
  const shownError = localError ?? (error ? "토큰이 올바르지 않습니다." : null);

  return (
    <div className="flex min-h-screen items-center justify-center px-4">
      <form
        className="w-full max-w-sm space-y-5 rounded-xl border border-slate-800 bg-slate-900 p-6 shadow-xl"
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
        <div>
          <h1 className="text-lg font-semibold text-slate-50">AWS ASM</h1>
          <p className="mt-1 text-sm text-slate-400">관리자 토큰으로 로그인합니다. 토큰은 이 탭의 세션에만 보관됩니다.</p>
        </div>
        <Field label="관리자 토큰" htmlFor="token" error={shownError}>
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
        <Button type="submit" variant="primary" className="w-full" busy={checking}>
          로그인
        </Button>
      </form>
    </div>
  );
}
