import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { ApiError } from "./api/client";
import App from "./App";
import { AuthProviderBoundary, authProvider } from "./auth";
import "./index.css";

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      // 4xx는 재시도해도 같은 결과
      retry: (count, err) =>
        !(err instanceof ApiError && err.status >= 400 && err.status < 500) &&
        count < 2,
      refetchOnWindowFocus: false,
    },
  },
});

// 인증 설정(/api/v1/auth/config)과 저장된 OIDC 세션을 먼저 읽은 뒤 그린다
void authProvider.init().finally(() =>
  createRoot(document.getElementById("root")!).render(
    <StrictMode>
      <QueryClientProvider client={queryClient}>
        <AuthProviderBoundary>
          <App />
        </AuthProviderBoundary>
      </QueryClientProvider>
    </StrictMode>,
  ),
);
