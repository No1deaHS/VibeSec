import { describe, expect, it } from "vitest";
import { parseSetupParams } from "./github-setup";

const STATE = "s".repeat(43);
const parse = (query: string) => parseSetupParams(new URLSearchParams(query));

describe("GitHub App Setup URL 쿼리 해석", () => {
  it("설치 직후: installation_id 와 state 로 연결을 요청한다", () => {
    expect(
      parse(`installation_id=5001&setup_action=install&state=${STATE}`),
    ).toEqual({ kind: "link", installationId: 5001, state: STATE });
  });

  it("조직 저장소 설치 요청(승인 대기)은 연결하지 않는다", () => {
    expect(parse("setup_action=request")).toEqual({ kind: "request" });
  });

  it("GitHub 에서 저장소 선택만 바꾸고 돌아오면(state 없음) 목록으로 보낸다", () => {
    expect(parse("installation_id=5001&setup_action=update")).toEqual({
      kind: "updated",
    });
  });

  it.each([
    ["설치 번호 없음", `setup_action=install&state=${STATE}`],
    ["숫자가 아닌 설치 번호", `installation_id=12abc&state=${STATE}`],
    ["state 없이 설치", "installation_id=5001&setup_action=install"],
    ["너무 짧은 state", "installation_id=5001&state=abc"],
  ])("%s 이면 다시 시작하라고 안내한다", (_label, query) => {
    const result = parse(query);
    expect(result.kind).toBe("invalid");
    if (result.kind === "invalid")
      expect(result.message).toContain("GitHub 연결");
  });
});
