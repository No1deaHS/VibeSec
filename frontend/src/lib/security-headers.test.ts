import { describe, expect, it } from "vitest";
import nextConfig from "../../next.config";

/** next.config 의 headers() 가 모든 경로("/(.*)")에 붙이는 헤더 */
async function pageHeaders(): Promise<Record<string, string>> {
  const rules = (await nextConfig.headers?.()) ?? [];
  const all = rules.find((rule) => rule.source === "/(.*)");
  return Object.fromEntries((all?.headers ?? []).map((h) => [h.key, h.value]));
}

describe("페이지 보안 헤더 (next.config)", () => {
  it("모든 페이지에 클릭재킹·MIME 추측·리퍼러·브라우저 권한 헤더를 붙인다", async () => {
    expect(await pageHeaders()).toMatchObject({
      "X-Content-Type-Options": "nosniff",
      "X-Frame-Options": "DENY",
      "Referrer-Policy": "strict-origin-when-cross-origin",
      "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    });
    expect(nextConfig.poweredByHeader).toBe(false);
  });

  it("CSP 는 같은 출처만 허용하고, 개발 모드가 아니면 eval 을 막고 https 로 올린다", async () => {
    const csp = (await pageHeaders())["Content-Security-Policy"] ?? "";
    for (const directive of [
      "default-src 'self'",
      "connect-src 'self'",
      "object-src 'none'",
      "base-uri 'self'",
      "form-action 'self'",
      "frame-ancestors 'none'",
      "upgrade-insecure-requests",
    ]) {
      expect(csp).toContain(directive);
    }
    expect(csp).not.toContain("'unsafe-eval'");
  });
});
