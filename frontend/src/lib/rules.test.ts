import { describe, expect, it } from "vitest";
import { OWASP_OPTIONS } from "./owasp";
import { findRule, guideDescription, guideTitle, RULES } from "./rules";
import { PUBLIC_PATHS } from "./site";

describe("보안 가이드 카탈로그", () => {
  it("규칙 코드가 겹치지 않고 모든 가이드에 본문이 있다", () => {
    expect(RULES.length).toBeGreaterThanOrEqual(18);
    expect(new Set(RULES.map((r) => r.code)).size).toBe(RULES.length);
    for (const rule of RULES)
      expect(rule.guideMd, rule.code).toContain("## 안전한 코드");
  });

  it("코드로 규칙을 찾는다 (하이픈이 두 번 들어간 코드 포함)", () => {
    expect(findRule("VS-CLIENT-SECRET")?.code).toBe("VS-CLIENT-SECRET");
    expect(findRule("VS-NOPE")).toBeUndefined();
  });

  it("검색 결과용 제목에 규칙 이름이, 설명은 잘리지 않는 길이로 들어간다", () => {
    for (const rule of RULES) {
      expect(guideTitle(rule)).toContain(rule.name);
      expect(guideDescription(rule).length, rule.code).toBeLessThanOrEqual(160);
    }
  });
});

describe("스캔 결과 OWASP 필터", () => {
  it("규칙이 쓰는 OWASP 분류와 정확히 같다 (A06 의존성 포함)", () => {
    const used = [...new Set(RULES.map((r) => r.owasp))].sort();
    expect(OWASP_OPTIONS.map(([code]) => code)).toEqual(used);
  });
});

describe("사이트맵 공개 페이지", () => {
  it("홈·가이드 목록·가이드 전체·데이터 처리 안내·체험 안내만 넣는다", () => {
    expect(PUBLIC_PATHS).toHaveLength(RULES.length + 4);
    expect(PUBLIC_PATHS).toContain("/rules/VS-SQLI");
    expect(PUBLIC_PATHS).toContain("/tryout");
    expect(
      PUBLIC_PATHS.some((p) =>
        /^\/(scans|projects|vulnerabilities|login|signup)/.test(p),
      ),
    ).toBe(false);
  });
});
