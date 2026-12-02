/**
 * 체험 안내(/tryout)의 만족도 설문. 응답은 어디에도 저장하지 않고, 글로 정리해 사용자가 직접 복사해 보낸다.
 */

export const WHO_OPTIONS = [
  { value: "코딩 처음 배우는 중", label: "코딩을 배우는 중" },
  { value: "학생 개발자", label: "학생 개발자" },
  { value: "현업 개발자", label: "현업 개발자" },
  { value: "비개발자", label: "비개발자" },
] as const;

export const AI_OPTIONS = [
  { value: "자주 씀", label: "AI 코딩 도구를 자주 씀" },
  { value: "가끔 씀", label: "가끔 씀" },
  { value: "안 씀", label: "안 씀" },
] as const;

/** 1~5점 문항: 1점·5점 쪽 설명 */
export const SURVEY_SCALES = [
  {
    id: "overall",
    label: "전반적인 만족도",
    low: "매우 불만족",
    high: "매우 만족",
  },
  {
    id: "ease",
    label: "사용하기 쉬웠나요?",
    low: "매우 어려움",
    high: "매우 쉬움",
  },
  {
    id: "clarity",
    label: "결과(점수·위험 이유)를 이해하기 쉬웠나요?",
    low: "전혀 아님",
    high: "매우 그럼",
  },
  {
    id: "trust",
    label: "탐지 결과를 믿을 수 있었나요?",
    low: "전혀 아님",
    high: "매우 그럼",
  },
  {
    id: "fix",
    label: "추천 코드가 도움이 되었나요?",
    low: "전혀 아님",
    high: "매우 그럼",
  },
  {
    id: "speed",
    label: "속도는 만족스러웠나요?",
    low: "매우 느림",
    high: "충분히 빠름",
  },
  {
    id: "again",
    label: "내 프로젝트에 다시 쓸 의향이 있나요?",
    low: "전혀 없음",
    high: "꼭 쓰겠음",
  },
] as const;

export type ScaleId = (typeof SURVEY_SCALES)[number]["id"];

export interface SurveyAnswers {
  /** 개발 경험 (고르지 않으면 빈 문자열) */
  who: string;
  /** AI 코딩 도구 사용 (고르지 않으면 빈 문자열) */
  ai: string;
  /** 1~5점 문항의 점수 */
  scores: Partial<Record<ScaleId, number>>;
  good: string;
  bad: string;
  wish: string;
}

export type SurveyResponse =
  | { ok: true; text: string }
  | { ok: false; message: string };

const isScore = (value: number | undefined): value is number =>
  value !== undefined && Number.isInteger(value) && value >= 1 && value <= 5;

/**
 * "응답 만들기": 1~5점 문항을 모두 골랐으면 보낼 글을, 빠진 문항이 있으면 안내 문구를 돌려준다.
 * 개발 경험·AI 도구 사용·주관식은 선택이다.
 */
export function buildSurveyResponse(answers: SurveyAnswers): SurveyResponse {
  const missing = SURVEY_SCALES.filter(
    (scale) => !isScore(answers.scores[scale.id]),
  );
  if (missing.length > 0) {
    return {
      ok: false,
      message: `점수 문항 ${missing.length}개가 비어 있습니다: ${missing.map((scale) => scale.label).join(", ")}`,
    };
  }
  const lines = [
    "[VibeSec 만족도 설문 응답]",
    `개발 경험: ${answers.who || "선택 안 함"}`,
    `AI 코딩 도구: ${answers.ai || "선택 안 함"}`,
    ...SURVEY_SCALES.map(
      (scale) => `${scale.label}: ${answers.scores[scale.id]} / 5`,
    ),
    `좋았던 점: ${answers.good.trim() || "-"}`,
    `불편했던 점: ${answers.bad.trim() || "-"}`,
    `바라는 기능: ${answers.wish.trim() || "-"}`,
  ];
  return { ok: true, text: lines.join("\n") };
}
