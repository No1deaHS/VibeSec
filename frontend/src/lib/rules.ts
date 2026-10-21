// 보안 가이드 규칙 카탈로그. backend 의 규칙에서 생성한 JSON 을 빌드 때 읽어 가이드를 HTML 로 렌더링한다.
// 규칙을 바꾸면 backend 에서 npm run export:rules 로 다시 만든다 (최신이 아니면 backend 테스트가 실패한다).
import catalog from "../generated/rules.json";
import type { RuleDetail } from "./types";

export const RULES = catalog as RuleDetail[];

export function findRule(code: string): RuleDetail | undefined {
  return RULES.find((rule) => rule.code === code);
}

/** 가이드 페이지 제목 (루트 레이아웃 템플릿이 뒤에 " | VibeSec" 를 붙인다) */
export function guideTitle(rule: Pick<RuleDetail, "name">): string {
  return `${rule.name} 방어 방법과 안전한 코드 예시`;
}

/** 검색 결과 스니펫용 설명. 모든 가이드에 취약한 코드·안전한 코드·체크리스트 절이 있다. */
export function guideDescription(
  rule: Pick<RuleDetail, "description">,
): string {
  return `${rule.description} 취약한 코드와 안전한 코드, 체크리스트를 정리했습니다.`;
}
