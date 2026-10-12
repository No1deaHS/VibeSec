/**
 * 로그인 후 돌아갈 경로: 같은 출처의 경로만 허용해 오픈 리다이렉트를 막는다.
 * 접두어 문자열 검사만으로는 "/\t/evil.com" 처럼 브라우저가 탭을 지워 "//evil.com" 으로 해석하는 값을
 * 막지 못하므로, 브라우저와 같은 규칙의 URL 파서로 해석한 뒤 출처를 비교한다.
 */
export function safeNextPath(
  value: string | null,
  origin: string = typeof window === "undefined"
    ? "http://localhost"
    : window.location.origin,
): string {
  const fallback = "/scans";
  if (!value?.startsWith("/")) return fallback;
  try {
    const url = new URL(value, origin);
    if (url.origin !== new URL(origin).origin) return fallback;
    return `${url.pathname}${url.search}${url.hash}`;
  } catch {
    return fallback;
  }
}
