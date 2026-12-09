import { useQuery, useQueryClient } from "@tanstack/react-query";
import { createContext, useContext, useSyncExternalStore, type ReactNode } from "react";
import { api, unwrap } from "../api/client";
import type { Principal } from "../api/types";
import { authProvider } from "./provider";

export { authProvider };

type AuthState = {
  authenticated: boolean;
  principal: Principal | undefined;
  checking: boolean;
  error: unknown;
  login: (credential?: string) => Promise<void>;
  logout: () => void;
};

const Ctx = createContext<AuthState | null>(null);

export function AuthProviderBoundary({ children }: { children: ReactNode }) {
  const qc = useQueryClient();
  const authenticated = useSyncExternalStore(
    (cb) => authProvider.subscribe(cb),
    () => authProvider.isAuthenticated(),
  );
  const me = useQuery({
    queryKey: ["me", authenticated],
    queryFn: () => unwrap(api.GET("/api/v1/me")),
    enabled: authenticated,
    retry: false,
    staleTime: 5 * 60_000,
  });
  const state: AuthState = {
    authenticated: authenticated && me.isSuccess,
    principal: me.data,
    checking: authenticated && me.isPending,
    error: me.error,
    login: (c) => authProvider.login(c),
    logout: () => {
      authProvider.logout();
      qc.clear();
    },
  };
  return <Ctx.Provider value={state}>{children}</Ctx.Provider>;
}

export function useAuth(): AuthState {
  const v = useContext(Ctx);
  if (!v) throw new Error("useAuth outside AuthProviderBoundary");
  return v;
}
