"use client";

import { usePathname, useRouter } from "next/navigation";
import {
  createContext,
  type ReactNode,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import { ApiError, apiFetch, type Envelope, type RequestOptions } from "./api";
import { apiDownload, saveBlob } from "./download";

/**
 * Access Token(기본 15분)은 메모리에만 둔다: 저장소에 남지 않아 XSS 로 꺼내 가기 어렵다.
 * Refresh Token 은 서버가 httpOnly 쿠키로 주므로 JS 가 볼 수 없고, 새로고침·새 탭에서는 /auth/refresh 로 다시 받는다.
 */
const LEGACY_TOKEN_KEY = "vibesec.accessToken"; // 예전 버전이 sessionStorage 에 남긴 토큰

interface AuthState {
  token: string | null;
  ready: boolean;
  signIn: (token: string) => void;
  signOut: () => Promise<void>;
  /** 쿠키로 새 Access Token 을 받는다 (실패하면 null = 로그아웃 상태). 동시에 부르면 한 번만 요청한다. */
  refresh: () => Promise<string | null>;
}

const AuthContext = createContext<AuthState | null>(null);

async function requestRefresh(): Promise<string | null> {
  try {
    const { data } = await apiFetch<{ accessToken: string }>("/auth/refresh", {
      method: "POST",
    });
    return data.accessToken;
  } catch {
    return null;
  }
}

export function AuthProvider({ children }: { children: ReactNode }) {
  const [token, setToken] = useState<string | null>(null);
  const [ready, setReady] = useState(false);
  const inflight = useRef<Promise<string | null> | null>(null);

  const refresh = useCallback(() => {
    inflight.current ??= requestRefresh()
      .then((next) => {
        setToken(next);
        return next;
      })
      .finally(() => {
        inflight.current = null;
      });
    return inflight.current;
  }, []);

  useEffect(() => {
    try {
      sessionStorage.removeItem(LEGACY_TOKEN_KEY);
    } catch {
      // 저장소를 쓸 수 없는 환경(사생활 보호 모드 등)
    }
    // 새로고침·새 탭: 쿠키가 있으면 로그인 상태를 되살린다.
    void refresh().finally(() => setReady(true));
  }, [refresh]);

  const signIn = useCallback((value: string) => setToken(value), []);

  const signOut = useCallback(async () => {
    setToken(null);
    // 서버에서 이 로그인의 Refresh Token 을 폐기하고 쿠키를 지운다.
    await apiFetch("/auth/logout", { method: "POST" }).catch(() => undefined);
  }, []);

  const value = useMemo(
    () => ({ token, ready, signIn, signOut, refresh }),
    [token, ready, signIn, signOut, refresh],
  );
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthState {
  const context = useContext(AuthContext);
  if (!context) throw new Error("AuthProvider 안에서만 사용할 수 있습니다");
  return context;
}

/**
 * 토큰을 붙여 요청한다. 401(Access Token 만료)이면 쿠키로 한 번 갱신해 다시 시도하고,
 * 갱신도 실패하면 로그아웃 후 로그인 화면으로 보낸다.
 */
function useWithRefresh() {
  const { token, refresh, signOut } = useAuth();
  const router = useRouter();
  return useCallback(
    async <T,>(call: (token: string | null) => Promise<T>): Promise<T> => {
      try {
        return await call(token);
      } catch (error) {
        if (!(error instanceof ApiError) || error.status !== 401) throw error;
        const next = await refresh();
        if (next) return call(next);
        await signOut();
        router.replace("/login");
        throw error;
      }
    },
    [token, refresh, signOut, router],
  );
}

export function useApi() {
  const withRefresh = useWithRefresh();
  return useCallback(
    <T,>(
      path: string,
      options: Omit<RequestOptions, "token"> = {},
    ): Promise<Envelope<T>> =>
      withRefresh((token) => apiFetch<T>(path, { ...options, token })),
    [withRefresh],
  );
}

/** 첨부 파일(보고서 등)을 받아 브라우저 다운로드로 저장한다. 서버가 이름을 안 주면 fallbackName. */
export function useDownload() {
  const withRefresh = useWithRefresh();
  return useCallback(
    async (path: string, fallbackName: string): Promise<void> => {
      const { blob, filename } = await withRefresh((token) =>
        apiDownload(path, token),
      );
      saveBlob(blob, filename ?? fallbackName);
    },
    [withRefresh],
  );
}

export { safeNextPath } from "./redirect";

export function RequireAuth({ children }: { children: ReactNode }) {
  const { token, ready } = useAuth();
  const router = useRouter();
  const pathname = usePathname();

  useEffect(() => {
    // 쿼리도 함께 넘겨 로그인 뒤 그대로 돌아오게 한다 (GitHub Setup URL 의 installation_id·state 등)
    if (ready && !token)
      router.replace(
        `/login?next=${encodeURIComponent(pathname + window.location.search)}`,
      );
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
