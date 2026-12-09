// 인증 방식 추상화. 화면과 API 클라이언트는 AuthProvider 인터페이스만 안다.
//
// Phase 5 (D-049, D-050):
//  - 기본은 OIDC Authorization Code + PKCE (SPA 공개 클라이언트, oidc-client-ts).
//    토큰은 메모리 + sessionStorage(탭을 닫으면 사라짐)에만 두고, 만료 전에 refresh token으로 자동 갱신한다.
//  - ADMIN_TOKEN은 break-glass(비상 접근) 전용. 서버가 허용할 때만 로그인 화면에 입력란이 보인다.
import { User, UserManager, WebStorageStateStore } from "oidc-client-ts";

export type AuthKind = "oidc" | "break-glass";

export type AuthConfig = {
  oidc_enabled: boolean;
  issuer: string | null;
  client_id: string | null;
  scope: string;
  break_glass_enabled: boolean;
};

export interface AuthProvider {
  /** 현재 로그인 방식. 로그인 전이면 null */
  readonly kind: AuthKind | null;
  readonly config: AuthConfig;
  /** API 요청에 붙일 Authorization 헤더 값. 로그인 전이면 null */
  authorizationHeader(): string | null;
  /** WebSocket은 헤더를 못 붙이므로 연결 직후 보낼 첫 메시지 */
  websocketHello(): string | null;
  isAuthenticated(): boolean;
  /** credential이 있으면 break-glass 토큰 로그인, 없으면 OIDC 리다이렉트를 시작한다 */
  login(credential?: string, returnTo?: string): Promise<void>;
  /** 사용자가 누른 로그아웃. OIDC는 IdP 세션까지 끝낸다(리다이렉트) */
  logout(): void;
  /** 서버가 401을 주면: 로컬 세션만 지우고 로그인 화면으로 */
  reset(): void;
  subscribe(listener: () => void): () => void;
}

const TOKEN_KEY = "asm.token";
export const CALLBACK_PATH = "/auth/callback";
const FALLBACK_CONFIG: AuthConfig = { oidc_enabled: false, issuer: null, client_id: null, scope: "openid", break_glass_enabled: true };

class AppAuthProvider implements AuthProvider {
  config: AuthConfig = FALLBACK_CONFIG;
  private listeners = new Set<() => void>();
  private breakGlass: string | null = sessionStorage.getItem(TOKEN_KEY);
  private user: User | null = null;
  private manager: UserManager | null = null;

  /** 앱 시작 시 한 번: 서버의 공개 인증 설정을 읽고 OIDC 세션을 복원한다. */
  async init(): Promise<void> {
    try {
      const r = await fetch("/api/v1/auth/config");
      if (r.ok) this.config = (await r.json()) as AuthConfig;
    } catch {
      // API에 닿지 않으면 기본값(토큰 입력)으로 로그인 화면을 보여 준다
    }
    if (!this.config.break_glass_enabled) this.clearBreakGlass();
    if (!this.config.oidc_enabled || !this.config.issuer || !this.config.client_id) return;
    const origin = window.location.origin;
    const m = new UserManager({
      authority: this.config.issuer,
      client_id: this.config.client_id,
      redirect_uri: origin + CALLBACK_PATH,
      post_logout_redirect_uri: origin + "/login",
      response_type: "code",
      scope: this.config.scope,
      userStore: new WebStorageStateStore({ store: window.sessionStorage }),
      stateStore: new WebStorageStateStore({ store: window.sessionStorage }),
      automaticSilentRenew: true, // refresh token으로 만료 전 갱신
      accessTokenExpiringNotificationTimeInSeconds: 60,
      monitorSession: false,
      loadUserInfo: false,
    });
    this.manager = m;
    m.events.addUserLoaded((u) => this.setUser(u));
    m.events.addUserUnloaded(() => this.setUser(null));
    m.events.addSilentRenewError(() => void m.removeUser());
    m.events.addAccessTokenExpired(() => {
      // 갱신 실패로 만료되면 로그인 화면으로
      if (this.user && this.user.expired) void m.removeUser();
    });
    const u = await m.getUser().catch(() => null);
    if (u && !u.expired) this.user = u;
    else if (u && u.refresh_token) {
      this.user = await m.signinSilent().catch(() => null);
    }
  }

  get kind(): AuthKind | null {
    if (this.oidcToken()) return "oidc";
    if (this.breakGlass) return "break-glass";
    return null;
  }

  private oidcToken(): string | null {
    return this.user && !this.user.expired ? this.user.access_token : null;
  }

  private token(): string | null {
    return this.oidcToken() ?? this.breakGlass;
  }

  authorizationHeader() {
    const t = this.token();
    return t ? `Bearer ${t}` : null;
  }

  websocketHello() {
    const t = this.token();
    return t ? JSON.stringify({ token: t }) : null;
  }

  isAuthenticated() {
    return this.token() !== null;
  }

  async login(credential?: string, returnTo?: string) {
    if (credential !== undefined) {
      const t = credential.trim();
      if (!t) throw new Error("토큰을 입력하세요.");
      this.breakGlass = t;
      sessionStorage.setItem(TOKEN_KEY, t);
      this.emit();
      return;
    }
    if (!this.manager) throw new Error("SSO 로그인이 설정되어 있지 않습니다.");
    await this.manager.signinRedirect({ state: { returnTo: returnTo ?? "/" } });
  }

  /** /auth/callback: 인가 코드를 토큰으로 교환하고, 돌아갈 주소를 돌려준다. */
  async completeLogin(): Promise<string> {
    if (!this.manager) throw new Error("SSO 로그인이 설정되어 있지 않습니다.");
    const u = await this.manager.signinRedirectCallback();
    this.clearBreakGlass();
    this.setUser(u);
    const back = (u.state as { returnTo?: string } | undefined)?.returnTo;
    // 오픈 리다이렉트 방지: 같은 출처의 경로만
    return back && back.startsWith("/") && !back.startsWith("//") ? back : "/";
  }

  logout() {
    const u = this.user;
    this.clearBreakGlass();
    if (u && this.manager) {
      this.user = null;
      void this.manager.signoutRedirect({ id_token_hint: u.id_token }).catch(() => this.manager?.removeUser());
      return;
    }
    this.emit();
  }

  reset() {
    this.clearBreakGlass();
    if (this.user) {
      this.user = null;
      void this.manager?.removeUser();
    }
    this.emit();
  }

  subscribe(listener: () => void) {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }

  private clearBreakGlass() {
    this.breakGlass = null;
    sessionStorage.removeItem(TOKEN_KEY);
  }

  private setUser(u: User | null) {
    this.user = u;
    this.emit();
  }

  private emit() {
    this.listeners.forEach((l) => l());
  }
}

/** 앱 전체에서 쓰는 단일 인증 공급자. */
export const authProvider = new AppAuthProvider();
