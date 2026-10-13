import { describe, expect, it } from "vitest";
import { filenameFromDisposition } from "./download";

describe("filenameFromDisposition", () => {
  it("filename* 의 한글 이름을 우선한다", () => {
    const header = `attachment; filename="vibesec-scan-7.html"; filename*=UTF-8''${encodeURIComponent("vibesec-데모 앱-7.html")}`;
    expect(filenameFromDisposition(header)).toBe("vibesec-데모 앱-7.html");
  });

  it("filename* 이 없거나 깨졌으면 filename 을 쓴다", () => {
    expect(
      filenameFromDisposition('attachment; filename="vibesec-scan-7.sarif"'),
    ).toBe("vibesec-scan-7.sarif");
    expect(
      filenameFromDisposition(
        "attachment; filename=\"vibesec-scan-7.html\"; filename*=UTF-8''%E0%A4%A",
      ),
    ).toBe("vibesec-scan-7.html");
    expect(filenameFromDisposition("attachment; filename=report.html")).toBe(
      "report.html",
    );
  });

  it("경로 구분자는 _ 로 바꾸고, 이름이 없으면 null", () => {
    expect(
      filenameFromDisposition(
        `attachment; filename*=UTF-8''${encodeURIComponent("../a\\b.html")}`,
      ),
    ).toBe(".._a_b.html");
    expect(filenameFromDisposition("attachment")).toBeNull();
    expect(filenameFromDisposition(null)).toBeNull();
  });
});
