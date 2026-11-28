import type { Scan } from "./types";

export interface PullRequestBacklink {
  /** 예: "GitHub PR #12 · kim/demo" */
  label: string;
  href: string;
}

/**
 * GitHub PR 에서 온 스캔이면 결과 화면 맨 위에 보여 줄 PR 정보와 돌아갈 주소.
 * 주소는 서버가 Webhook 으로 받아 저장한 PR 주소지만, http(s) 가 아니면(javascript: 등) 링크를 만들지 않는다.
 */
export function pullRequestBacklink(
  pullRequest: Scan["pullRequest"],
): PullRequestBacklink | null {
  if (!pullRequest) return null;
  let url: URL;
  try {
    url = new URL(pullRequest.url);
  } catch {
    return null;
  }
  if (url.protocol !== "https:" && url.protocol !== "http:") return null;
  return {
    label: `GitHub PR #${pullRequest.number} · ${pullRequest.repository}`,
    href: url.href,
  };
}
