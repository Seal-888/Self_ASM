import { useQuery, useQueryClient } from "@tanstack/react-query";
import { createContext, useContext, useSyncExternalStore, type ReactNode } from "react";
import { api, unwrap } from "../api/client";
import type { Principal } from "../api/types";
import { authProvider } from "./provider";

export { authProvider };

export type Role = "viewer" | "operator" | "admin";
const RANK: Record<Role, number> = { viewer: 1, operator: 2, admin: 3 };

type AuthState = {
  authenticated: boolean;
  principal: Principal | undefined;
  checking: boolean;
  error: unknown;
  login: (credential?: string, returnTo?: string) => Promise<void>;
  logout: () => void;
  /** 최소 역할 이상인지. 서버가 최종 판단하고(403), 화면은 버튼을 숨기거나 비활성화하는 데만 쓴다 */
  can: (min: Role) => boolean;
};

const Ctx = createContext<AuthState | null>(null);

export function AuthProviderBoundary({ children }: { children: ReactNode }) {
  const qc = useQueryClient();
  const authenticated = useSyncExternalStore(
    (cb) => authProvider.subscribe(cb),
    () => authProvider.isAuthenticated(),
  );
  const kind = useSyncExternalStore(
    (cb) => authProvider.subscribe(cb),
    () => authProvider.kind,
  );
  const me = useQuery({
    queryKey: ["me", kind],
    queryFn: () => unwrap(api.GET("/api/v1/me")),
    enabled: authenticated,
    retry: false,
    staleTime: 60_000,
  });
  const role = me.data?.role as Role | null | undefined;
  const state: AuthState = {
    authenticated: authenticated && me.isSuccess,
    principal: me.data,
    checking: authenticated && me.isPending,
    error: me.error,
    login: (c, r) => authProvider.login(c, r),
    logout: () => {
      qc.clear();
      authProvider.logout();
    },
    can: (min) => !!role && RANK[role] >= RANK[min],
  };
  return <Ctx.Provider value={state}>{children}</Ctx.Provider>;
}

export function useAuth(): AuthState {
  const v = useContext(Ctx);
  if (!v) throw new Error("useAuth outside AuthProviderBoundary");
  return v;
}

export const ROLE_LABEL: Record<Role, string> = { admin: "관리자", operator: "운영자", viewer: "조회자" };
