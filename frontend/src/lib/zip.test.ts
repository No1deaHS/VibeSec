import { strToU8, zipSync } from "fflate";
import { describe, expect, it } from "vitest";
import { readZip, safeZipPath, ZIP_LIMITS, ZipError } from "./zip";

const acceptAll = () => true;

describe("zip 업로드", () => {
  it("항목을 풀어 경로·내용을 돌려주고, 고르지 않은 항목은 풀지 않는다", async () => {
    const zip = zipSync({
      "app/src/index.js": strToU8("eval(req.query.code);"),
      "app/logo.png": new Uint8Array([137, 80, 78, 71]),
      "app/README.md": strToU8("# 설명"),
    });
    const result = await readZip(zip, (path) => path.endsWith(".js"));
    expect(result.entries.map((e) => e.path)).toEqual(["app/src/index.js"]);
    expect(await result.entries[0]?.text()).toBe("eval(req.query.code);");
    expect(result.skipped).toBe(2);
  });

  it("../·절대 경로 항목(zip slip)은 풀지 않고 따로 알린다", async () => {
    const zip = zipSync({
      "ok.js": strToU8("ok()"),
      "../../evil.js": strToU8("evil()"),
      "/etc/passwd": strToU8("root"),
    });
    const result = await readZip(zip, acceptAll);
    expect(result.entries.map((e) => e.path)).toEqual(["ok.js"]);
    expect(result.unsafe.sort()).toEqual(["../../evil.js", "/etc/passwd"]);
  });

  it("macOS 메타데이터·바이너리는 제외한다", async () => {
    const zip = zipSync({
      "__MACOSX/app/._index.js": strToU8("meta"),
      "app/._index.js": strToU8("meta"),
      "app/bin.js": new Uint8Array([97, 0, 98]),
      "app/index.js": strToU8("ok()"),
    });
    const result = await readZip(zip, acceptAll);
    expect(result.entries.map((e) => e.path)).toEqual(["app/index.js"]);
  });

  it("풀어서 읽을 총량이 한도를 넘으면(압축 폭탄) 중단한다", async () => {
    // 같은 글자 반복은 압축률이 매우 높다: 수 MB 가 수 KB 로 줄어든다
    const big = new Uint8Array(12 * 1024 * 1024).fill(97);
    const zip = zipSync({ "a.js": big, "b.js": big, "c.js": big });
    expect(zip.length).toBeLessThan(ZIP_LIMITS.maxExtractBytes / 100);
    await expect(readZip(zip, acceptAll)).rejects.toBeInstanceOf(ZipError);
  });

  it.each([
    ["./src/a.js", "src/a.js"],
    ["src\\routes\\a.js", "src/routes/a.js"],
    ["src/", null],
    ["C:/Windows/win.ini", null],
    ["a//b.js", null],
  ])("경로 %s → %s", (name, expected) => {
    expect(safeZipPath(name)).toBe(expected);
  });
});
