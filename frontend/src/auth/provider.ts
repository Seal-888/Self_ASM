// 인증 방식 추상화. 화면과 API 클라이언트는 이 인터페이스만 안다.
// 지금은 ADMIN_TOKEN(Bearer)을 sessionStorage에 보관하는 TokenAuthProvider 하나뿐이고,
// OIDC로 바꿀 때는 같은 인터페이스의 OidcAuthProvider를 만들어 auth/index.ts에서 교체한다.

export type AuthKind = "admin-token" | "oidc";

export interface AuthProvider {
  readonly kind: AuthKind;
  /** API 요청에 붙일 Authorization 헤더 값. 로그인 전이면 null */
  authorizationHeader(): string | null;
  /** WebSocket은 헤더를 못 붙이므로 연결 직후 보낼 첫 메시지 */
  websocketHello(): string | null;
  isAuthenticated(): boolean;
  /** 토큰 방식은 입력값을 받고, OIDC는 리다이렉트를 시작한다 */
  login(credential?: string): Promise<void>;
  logout(): void;
  /** 로그인 상태가 바뀌면 호출 (다른 탭 포함) */
  subscribe(listener: () => void): () => void;
}

const TOKEN_KEY = "asm.token";

export class TokenAuthProvider implements AuthProvider {
  readonly kind = "admin-token" as const;
  private listeners = new Set<() => void>();
  // sessionStorage: 탭을 닫으면 사라진다. localStorage보다 노출 기간이 짧다.
  private token: string | null = sessionStorage.getItem(TOKEN_KEY);

  authorizationHeader() {
    return this.token ? `Bearer ${this.token}` : null;
  }
  websocketHello() {
    return this.token ? JSON.stringify({ token: this.token }) : null;
  }
  isAuthenticated() {
    return !!this.token;
  }
  async login(credential?: string) {
    const t = credential?.trim();
    if (!t) throw new Error("토큰을 입력하세요.");
    this.token = t;
    sessionStorage.setItem(TOKEN_KEY, t);
    this.emit();
  }
  logout() {
    this.token = null;
    sessionStorage.removeItem(TOKEN_KEY);
    this.emit();
  }
  subscribe(listener: () => void) {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }
  private emit() {
    this.listeners.forEach((l) => l());
  }
}

/** 앱 전체에서 쓰는 단일 인증 공급자. OIDC 전환 시 이 한 줄을 바꾼다. */
export const authProvider: AuthProvider = new TokenAuthProvider();
