import { describe, expect, it } from "vitest";
import { safeNextPath } from "./redirect";

const ORIGIN = "http://localhost:3000";
const BACKSLASH = String.fromCharCode(92);

describe("로그인 후 이동 경로 (오픈 리다이렉트 방지)", () => {
  it("같은 출처의 경로·쿼리·해시는 그대로 둔다", () => {
    expect(safeNextPath("/scans/12?tab=files#v3", ORIGIN)).toBe(
      "/scans/12?tab=files#v3",
    );
  });

  it.each([
    "/\t/evil.com",
    "/\n/evil.com",
    "//evil.com",
    `/${BACKSLASH}evil.com`,
    "https://evil.com",
    "javascript:alert(1)",
  ])("%j 는 기본 경로로 바꾼다", (value) => {
    expect(safeNextPath(value, ORIGIN)).toBe("/scans");
  });

  it("값이 없으면 기본 경로", () => {
    expect(safeNextPath(null, ORIGIN)).toBe("/scans");
  });
});
