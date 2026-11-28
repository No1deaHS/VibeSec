import { describe, expect, it } from "vitest";
import { pullRequestBacklink } from "./pull-request";

const PR = {
  number: 12,
  repository: "kim/demo",
  url: "https://github.com/kim/demo/pull/12",
};

describe("결과 화면의 PR 로 돌아가기", () => {
  it("PR 스캔이면 PR 번호·저장소와 PR 주소를 돌려준다", () => {
    expect(pullRequestBacklink(PR)).toEqual({
      label: "GitHub PR #12 · kim/demo",
      href: "https://github.com/kim/demo/pull/12",
    });
  });

  it.each([
    null,
    undefined,
  ])("업로드 스캔(%s)이면 아무것도 표시하지 않는다", (value) => {
    expect(pullRequestBacklink(value)).toBeNull();
  });

  it.each([
    "javascript:alert(1)",
    "data:text/html,<script>alert(1)</script>",
    "/kim/demo/pull/12",
    "",
  ])("http(s) 주소가 아닌 %j 는 링크를 만들지 않는다", (url) => {
    expect(pullRequestBacklink({ ...PR, url })).toBeNull();
  });
});
