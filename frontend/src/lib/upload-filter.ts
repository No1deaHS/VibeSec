import ignore, { type Ignore } from "ignore";

/**
 * 업로드 파일 거르기: 선택한 폴더의 .gitignore 를 읽어 GitHub 에 올라가지 않는 파일을 빼고,
 * 실제 값이 담긴 .env 가 GitHub 에 올라가는지(= 유출 위험) 판단한다.
 */

/** 실제 값이 담긴 .env 파일인지 (.env.example 같은 견본 파일은 제외) */
const ENV_FILE = /(^|\/)\.env(\.[\w-]+)?$/i;
const ENV_TEMPLATE = /\.(example|sample|template|dist|defaults?)$/i;
export const isRealEnvFile = (path: string) =>
  ENV_FILE.test(path) && !ENV_TEMPLATE.test(path);

export const isGitignoreFile = (path: string) =>
  /(^|\/)\.gitignore$/.test(path);

export interface GitignoreRule {
  /** 이 .gitignore 가 있는 폴더 경로 ("" 또는 "/" 로 끝남) */
  base: string;
  matcher: Ignore;
}

export function buildGitignoreRules(
  gitignores: { path: string; content: string }[],
): GitignoreRule[] {
  return gitignores.map(({ path, content }) => ({
    base: path.slice(0, path.length - ".gitignore".length),
    matcher: ignore().add(content),
  }));
}

/** 이 파일에 적용되는 .gitignore 가 있는지 = GitHub 에 올라가는지 판단할 근거가 있는지 */
export function isCoveredByGitignore(
  path: string,
  rules: GitignoreRule[],
): boolean {
  return rules.some((rule) => path.startsWith(rule.base));
}

/** 상위 폴더의 .gitignore 중 하나라도 이 파일을 제외하면 true (GitHub 에 올라가지 않는 파일) */
export function isGitIgnored(path: string, rules: GitignoreRule[]): boolean {
  for (const rule of rules) {
    if (!path.startsWith(rule.base)) continue;
    const relative = path.slice(rule.base.length);
    if (relative && rule.matcher.ignores(relative)) return true;
  }
  return false;
}
