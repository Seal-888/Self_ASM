import { lazy, Suspense, useEffect, type ReactNode } from "react";
import { useAuth, type Role } from "./auth";
import { CALLBACK_PATH } from "./auth/provider";
import { Layout } from "./components/Layout";
import { EmptyState, LoadingState } from "./components/ui";
import Assets from "./pages/Assets";
import Aws from "./pages/Aws";
import Changes from "./pages/Changes";
import Findings from "./pages/Findings";
import AuditLogs from "./pages/AuditLogs";
import Login, { AuthCallback, NoAccess } from "./pages/Login";
import Scans from "./pages/Scans";
import Settings from "./pages/Settings";
import Targets from "./pages/Targets";
import Users from "./pages/Users";
import { Link, matchPath, navigate, useLocation } from "./router";

// 차트 라이브러리(recharts)가 큰 Overview만 별도 청크로 분리
const Overview = lazy(() => import("./pages/Overview"));

/** 역할이 모자라면 화면 대신 안내 (서버도 403으로 막는다) */
function Guard({ min, children }: { min: Role; children: ReactNode }) {
  const { can } = useAuth();
  if (!can(min)) return <EmptyState title="이 화면을 볼 권한이 없습니다">관리자 역할이 필요합니다.</EmptyState>;
  return <>{children}</>;
}

function Routes() {
  const { pathname } = useLocation();
  if (pathname === "/") return <Overview />;
  if (pathname === "/targets") return <Targets />;
  if (pathname === "/scans") return <Scans />;
  if (pathname === "/assets") return <Assets />;
  if (pathname === "/findings") return <Findings />;
  if (pathname === "/changes") return <Changes />;
  if (pathname === "/aws") return <Guard min="admin"><Aws /></Guard>;
  if (pathname === "/admin/users") return <Guard min="admin"><Users /></Guard>;
  if (pathname === "/admin/audit") return <Guard min="admin"><AuditLogs /></Guard>;
  if (pathname === "/settings") return <Settings />;
  const scan = matchPath("/scans/:id", pathname);
  if (scan) return <Scans key={scan.id} id={scan.id} />;
  const host = matchPath("/assets/:id", pathname);
  if (host) return <Assets key={host.id} id={host.id} />;
  return (
    <EmptyState title="페이지를 찾을 수 없습니다" action={<Link to="/" className="text-sm text-sky-400 hover:underline">Overview로 →</Link>} />
  );
}

export default function App() {
  const { authenticated, checking, principal } = useAuth();
  const { pathname } = useLocation();
  useEffect(() => {
    if (authenticated && pathname === "/login") navigate("/", { replace: true });
  }, [authenticated, pathname]);
  if (pathname === CALLBACK_PATH) return <AuthCallback />;
  if (checking) return <LoadingState label="세션 확인 중…" />;
  if (!authenticated) return <Login />;
  if (!principal?.role) return <NoAccess />;
  return (
    <Layout>
      <Suspense fallback={<LoadingState />}>
        <Routes />
      </Suspense>
    </Layout>
  );
}
