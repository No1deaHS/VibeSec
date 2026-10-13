import { describe, expect, it } from "vitest";
import { compactLockfile, isPackageLock } from "./lockfile";

describe("compactLockfile", () => {
  it("직접 설치된 패키지의 버전만 남긴다 (v2·v3)", () => {
    const lock = JSON.stringify({
      name: "shop",
      lockfileVersion: 3,
      packages: {
        "": { name: "shop", dependencies: { lodash: "^4.17.15" } },
        "node_modules/lodash": {
          version: "4.17.15",
          resolved: "https://registry.npmjs.org/lodash/-/lodash-4.17.15.tgz",
          integrity: "sha512-xxxx",
        },
        "node_modules/@scope/pkg": { version: "1.0.0" },
        "node_modules/a/node_modules/b": { version: "2.0.0" },
      },
    });
    expect(JSON.parse(compactLockfile(lock) ?? "")).toEqual({
      name: "shop",
      lockfileVersion: 3,
      packages: {
        "node_modules/lodash": { version: "4.17.15" },
        "node_modules/@scope/pkg": { version: "1.0.0" },
      },
    });
  });

  it("v1 은 최상위 dependencies 를 같은 형식으로 바꾸고, JSON 이 아니면 null", () => {
    const v1 = JSON.stringify({
      lockfileVersion: 1,
      dependencies: { express: { version: "4.18.2", requires: {} } },
    });
    expect(JSON.parse(compactLockfile(v1) ?? "").packages).toEqual({
      "node_modules/express": { version: "4.18.2" },
    });
    expect(compactLockfile("not json")).toBeNull();
  });

  it("package-lock.json 경로만 대상으로 한다", () => {
    expect(isPackageLock("package-lock.json")).toBe(true);
    expect(isPackageLock("web/package-lock.json")).toBe(true);
    expect(isPackageLock("web/my-package-lock.json")).toBe(false);
  });
});
