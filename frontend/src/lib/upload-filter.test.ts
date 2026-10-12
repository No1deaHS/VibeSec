import { describe, expect, it } from "vitest";
import {
  buildGitignoreRules,
  isCoveredByGitignore,
  isGitIgnored,
  isRealEnvFile,
} from "./upload-filter";

describe("실제 .env 파일 판별", () => {
  it.each([
    [".env", true],
    ["Vivesec/.env", true],
    ["app/.env.local", true],
    ["app/.env.production", true],
    ["Vivesec/.env.example", false],
    ["app/.env.sample", false],
    ["app/.env.template", false],
    ["src/env.ts", false],
  ])("%s → %s", (path, expected) => {
    expect(isRealEnvFile(path)).toBe(expected);
  });
});

describe(".gitignore 기반 자동 제외", () => {
  const rules = buildGitignoreRules([
    {
      path: "Vivesec/.gitignore",
      content: "node_modules/\nstrix_runs/\n.env\n.env.*\n!.env.example\n",
    },
    {
      path: "Vivesec/frontend/.gitignore",
      content: "/.next/\nnext-env.d.ts\n",
    },
  ]);

  it.each([
    ["Vivesec/strix_runs/vivesec_c644/run.json", true],
    ["Vivesec/strix_runs/vivesec_c644/.state/agents.json", true],
    ["Vivesec/.env", true],
    ["Vivesec/backend/.env.local", true],
    ["Vivesec/.env.example", false],
    ["Vivesec/backend/src/app.ts", false],
    ["Vivesec/frontend/next-env.d.ts", true],
    ["Vivesec/frontend/.next/server/page.js", true],
    ["Vivesec/frontend/src/app/page.tsx", false],
  ])("%s → 제외 %s", (path, expected) => {
    expect(isGitIgnored(path, rules)).toBe(expected);
  });

  it("하위 폴더의 .gitignore 는 그 폴더 안에만 적용된다", () => {
    expect(isGitIgnored("Vivesec/next-env.d.ts", rules)).toBe(false);
  });

  it(".gitignore 가 있는 폴더 안의 파일만 GitHub 업로드 여부를 판단할 수 있다", () => {
    expect(isCoveredByGitignore("Vivesec/.env", rules)).toBe(true);
    expect(isCoveredByGitignore("Other/.env", rules)).toBe(false);
  });

  it(".gitignore 에 .env 가 없으면 .env 는 GitHub 에 올라가는 파일이다", () => {
    const noEnvRule = buildGitignoreRules([
      { path: "proj/.gitignore", content: "node_modules/\ndist/\n" },
    ]);
    expect(isGitIgnored("proj/.env", noEnvRule)).toBe(false);
    expect(isCoveredByGitignore("proj/.env", noEnvRule)).toBe(true);
  });
});
