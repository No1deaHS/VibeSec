"use client";

import { usePathname, useRouter } from "next/navigation";
import {
  createContext,
  type ReactNode,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
} from "react";
import { ApiError, apiFetch, type Envelope, type RequestOptions } from "./api";

// Access Token 은 탭이 닫히면 사라지는 sessionStorage 에 둔다. (Refresh Token 은 2차 범위)
const TOKEN_KEY = "vibesec.accessToken";

interface AuthState {
  token: string | null;
  ready: boolean;
  signIn: (token: string) => void;
  signOut: () => void;
}

const AuthContext = createContext<AuthState | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [token, setToken] = useState<string | null>(null);
  const [ready, setReady] = useState(false);

  useEffect(() => {
    try {
      setToken(sessionStorage.getItem(TOKEN_KEY));
    } catch {
      // 저장소를 쓸 수 없는 환경(사생활 보호 모드 등)
    }
    setReady(true);
  }, []);

  const signIn = useCallback((value: string) => {
    try {
      sessionStorage.setItem(TOKEN_KEY, value);
    } catch {}
    setToken(value);
  }, []);

  const signOut = useCallback(() => {
    try {
      sessionStorage.removeItem(TOKEN_KEY);
    } catch {}
    setToken(null);
  }, []);

  const value = useMemo(
    () => ({ token, ready, signIn, signOut }),
    [token, ready, signIn, signOut],
  );
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthState {
  const context = useContext(AuthContext);
  if (!context) throw new Error("AuthProvider 안에서만 사용할 수 있습니다");
  return context;
}

/** 토큰을 붙여 API 를 호출한다. 401 이면 로그아웃 후 로그인 화면으로 보낸다. */
export function useApi() {
  const { token, signOut } = useAuth();
  const router = useRouter();
  return useCallback(
    async <T,>(
      path: string,
      options: Omit<RequestOptions, "token"> = {},
    ): Promise<Envelope<T>> => {
      try {
        return await apiFetch<T>(path, { ...options, token });
      } catch (error) {
        if (error instanceof ApiError && error.status === 401) {
          signOut();
          router.replace("/login");
        }
        throw error;
      }
    },
    [token, signOut, router],
  );
}

export { safeNextPath } from "./redirect";

export function RequireAuth({ children }: { children: ReactNode }) {
  const { token, ready } = useAuth();
  const router = useRouter();
  const pathname = usePathname();

  useEffect(() => {
    if (ready && !token)
      router.replace(`/login?next=${encodeURIComponent(pathname)}`);
  }, [ready, token, router, pathname]);

  if (!ready || !token) {
    return (
      <p className="py-16 text-center text-sm text-muted">
        로그인 상태를 확인하는 중…
      </p>
    );
  }
  return <>{children}</>;
}
