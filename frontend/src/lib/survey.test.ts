import { describe, expect, it } from "vitest";
import {
  buildSurveyResponse,
  SURVEY_SCALES,
  type SurveyAnswers,
} from "./survey";

const ALL_SCORES = {
  overall: 4,
  ease: 5,
  clarity: 3,
  trust: 4,
  fix: 2,
  speed: 1,
  again: 5,
} as const;

const answers = (overrides: Partial<SurveyAnswers> = {}): SurveyAnswers => ({
  who: "학생 개발자",
  ai: "가끔 씀",
  scores: { ...ALL_SCORES },
  good: "어느 줄이 왜 위험한지 바로 보여서 좋았다",
  bad: "",
  wish: "",
  ...overrides,
});

describe("만족도 설문 응답 글 만들기", () => {
  it("모든 점수 문항을 고르면 정해진 순서의 글을 만든다", () => {
    expect(
      buildSurveyResponse(answers({ bad: "추천 버튼을 찾기 어려웠다" })),
    ).toEqual({
      ok: true,
      text: [
        "[VibeSec 만족도 설문 응답]",
        "개발 경험: 학생 개발자",
        "AI 코딩 도구: 가끔 씀",
        "전반적인 만족도: 4 / 5",
        "사용하기 쉬웠나요?: 5 / 5",
        "결과(점수·위험 이유)를 이해하기 쉬웠나요?: 3 / 5",
        "탐지 결과를 믿을 수 있었나요?: 4 / 5",
        "추천 코드가 도움이 되었나요?: 2 / 5",
        "속도는 만족스러웠나요?: 1 / 5",
        "내 프로젝트에 다시 쓸 의향이 있나요?: 5 / 5",
        "좋았던 점: 어느 줄이 왜 위험한지 바로 보여서 좋았다",
        "불편했던 점: 추천 버튼을 찾기 어려웠다",
        "바라는 기능: -",
      ].join("\n"),
    });
  });

  it("선택 문항을 비우면 '선택 안 함'·'-' 로 적고, 주관식 앞뒤 공백은 지운다", () => {
    const result = buildSurveyResponse(
      answers({ who: "", ai: "", good: "  \n ", wish: "  Python 도 점검  " }),
    );
    expect(result.ok).toBe(true);
    const text = result.ok ? result.text : "";
    expect(text).toContain("개발 경험: 선택 안 함");
    expect(text).toContain("AI 코딩 도구: 선택 안 함");
    expect(text).toContain("좋았던 점: -");
    expect(text).toContain("바라는 기능: Python 도 점검");
  });

  it("점수 문항이 비어 있으면 글을 만들지 않고 빠진 문항을 알려 준다", () => {
    const { trust: _trust, speed: _speed, ...partial } = ALL_SCORES;
    expect(buildSurveyResponse(answers({ scores: partial }))).toEqual({
      ok: false,
      message:
        "점수 문항 2개가 비어 있습니다: 탐지 결과를 믿을 수 있었나요?, 속도는 만족스러웠나요?",
    });
    expect(buildSurveyResponse(answers({ scores: {} }))).toMatchObject({
      ok: false,
      message: expect.stringContaining(
        `점수 문항 ${SURVEY_SCALES.length}개가 비어 있습니다`,
      ),
    });
  });

  it("1~5 의 정수가 아닌 점수는 고르지 않은 것으로 본다", () => {
    for (const bad of [0, 6, 2.5, Number.NaN]) {
      const result = buildSurveyResponse(
        answers({ scores: { ...ALL_SCORES, overall: bad } }),
      );
      expect(result).toEqual({
        ok: false,
        message: "점수 문항 1개가 비어 있습니다: 전반적인 만족도",
      });
    }
  });
});
