import { lazy, Suspense } from "react";
import { useAuth } from "./auth";
import { Layout } from "./components/Layout";
import { EmptyState, LoadingState } from "./components/ui";
import Assets from "./pages/Assets";
import Aws from "./pages/Aws";
import Changes from "./pages/Changes";
import Findings from "./pages/Findings";
import Login from "./pages/Login";
import Scans from "./pages/Scans";
import Settings from "./pages/Settings";
import Targets from "./pages/Targets";
import { Link, matchPath, useLocation } from "./router";

// 차트 라이브러리(recharts)가 큰 Overview만 별도 청크로 분리
const Overview = lazy(() => import("./pages/Overview"));

function Routes() {
  const { pathname } = useLocation();
  if (pathname === "/") return <Overview />;
  if (pathname === "/targets") return <Targets />;
  if (pathname === "/scans") return <Scans />;
  if (pathname === "/assets") return <Assets />;
  if (pathname === "/findings") return <Findings />;
  if (pathname === "/changes") return <Changes />;
  if (pathname === "/aws") return <Aws />;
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
  const { authenticated, checking } = useAuth();
  if (checking) return <LoadingState label="세션 확인 중…" />;
  if (!authenticated) return <Login />;
  return (
    <Layout>
      <Suspense fallback={<LoadingState />}>
        <Routes />
      </Suspense>
    </Layout>
  );
}
