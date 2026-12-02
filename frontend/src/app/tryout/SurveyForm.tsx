"use client";

import { type FormEvent, useEffect, useRef, useState } from "react";
import { Button, inputClass } from "@/components/ui";
import { copyToClipboard } from "@/lib/clipboard";
import {
  AI_OPTIONS,
  buildSurveyResponse,
  type ScaleId,
  SURVEY_SCALES,
  WHO_OPTIONS,
} from "@/lib/survey";

const FIELDSET =
  "grid min-w-0 gap-2.5 rounded-lg border border-line bg-surface px-4 py-3.5";
const LEGEND = "px-1.5 text-sm font-semibold";
const POINTS = [1, 2, 3, 4, 5] as const;

/**
 * 만족도 설문: 응답은 저장하지 않는다. "응답 만들기"로 글을 만들고, 참여자가 "응답 복사"로 복사해 직접 보낸다.
 */
export function SurveyForm() {
  const [who, setWho] = useState("");
  const [ai, setAi] = useState("");
  const [scores, setScores] = useState<Partial<Record<ScaleId, number>>>({});
  const [good, setGood] = useState("");
  const [bad, setBad] = useState("");
  const [wish, setWish] = useState("");
  const [formStatus, setFormStatus] = useState("");
  const [result, setResult] = useState<{ text: string; made: number } | null>(
    null,
  );
  const [copyStatus, setCopyStatus] = useState("");
  const resultText = useRef<HTMLTextAreaElement>(null);

  // 응답을 만들 때마다 결과 글로 스크롤한다 (움직임 줄이기 설정이면 바로 이동).
  useEffect(() => {
    if (!result) return;
    const reduce = window.matchMedia(
      "(prefers-reduced-motion: reduce)",
    ).matches;
    resultText.current?.scrollIntoView({
      behavior: reduce ? "auto" : "smooth",
      block: "center",
    });
  }, [result]);

  function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const response = buildSurveyResponse({ who, ai, scores, good, bad, wish });
    if (!response.ok) {
      setFormStatus(response.message);
      return;
    }
    setFormStatus("");
    setCopyStatus("");
    setResult({ text: response.text, made: Date.now() });
  }

  async function onCopy() {
    if (!result) return;
    if (await copyToClipboard(result.text)) {
      setCopyStatus("복사했습니다.");
      return;
    }
    setCopyStatus(
      "자동 복사가 안 되어 글을 선택해 두었습니다. Ctrl+C(⌘+C)로 복사해 주세요.",
    );
    resultText.current?.focus();
    resultText.current?.select();
  }

  return (
    <>
      <form onSubmit={onSubmit} noValidate className="grid gap-4">
        <fieldset className={FIELDSET}>
          <legend className={LEGEND}>나에 대해</legend>
          <div
            role="radiogroup"
            aria-label="개발 경험"
            className="flex flex-wrap gap-x-4 gap-y-2 text-sm"
          >
            {WHO_OPTIONS.map((option) => (
              <label
                key={option.value}
                className="inline-flex cursor-pointer items-center gap-1.5"
              >
                <input
                  type="radio"
                  name="who"
                  value={option.value}
                  checked={who === option.value}
                  onChange={() => setWho(option.value)}
                  className="accent-accent"
                />
                {option.label}
              </label>
            ))}
          </div>
          <div
            role="radiogroup"
            aria-label="AI 코딩 도구 사용"
            className="flex flex-wrap gap-x-4 gap-y-2 text-sm"
          >
            {AI_OPTIONS.map((option) => (
              <label
                key={option.value}
                className="inline-flex cursor-pointer items-center gap-1.5"
              >
                <input
                  type="radio"
                  name="ai"
                  value={option.value}
                  checked={ai === option.value}
                  onChange={() => setAi(option.value)}
                  className="accent-accent"
                />
                {option.label}
              </label>
            ))}
          </div>
        </fieldset>

        {SURVEY_SCALES.map((scale) => (
          <fieldset key={scale.id} className={FIELDSET}>
            <legend className={LEGEND}>{scale.label}</legend>
            <div className="grid grid-cols-5 gap-1.5">
              {POINTS.map((point) => (
                <label
                  key={point}
                  className="grid cursor-pointer place-items-center gap-0.5 rounded-md border border-line px-1 py-2 text-center text-xs text-ink-2 has-checked:border-accent has-checked:bg-accent/10 has-checked:text-ink has-focus-visible:outline-2 has-focus-visible:outline-accent"
                >
                  <input
                    type="radio"
                    name={scale.id}
                    value={point}
                    checked={scores[scale.id] === point}
                    onChange={() =>
                      setScores((prev) => ({ ...prev, [scale.id]: point }))
                    }
                    className="sr-only"
                  />
                  <b className="font-mono text-base text-ink">{point}</b>
                  <span className="hidden sm:block">
                    {point === 1 ? scale.low : point === 5 ? scale.high : ""}
                  </span>
                </label>
              ))}
            </div>
            <div className="flex justify-between text-xs text-muted">
              <span>1 {scale.low}</span>
              <span>5 {scale.high}</span>
            </div>
          </fieldset>
        ))}

        <fieldset className={FIELDSET}>
          <legend className={LEGEND}>주관식</legend>
          <label
            htmlFor="survey-good"
            className="text-sm font-medium text-ink-2"
          >
            좋았던 점
          </label>
          <textarea
            id="survey-good"
            value={good}
            onChange={(e) => setGood(e.target.value)}
            placeholder="예: 어느 줄이 왜 위험한지 바로 보여서 좋았다"
            className={`${inputClass} min-h-21 resize-y`}
          />
          <label
            htmlFor="survey-bad"
            className="text-sm font-medium text-ink-2"
          >
            불편했거나 헷갈린 점
          </label>
          <textarea
            id="survey-bad"
            value={bad}
            onChange={(e) => setBad(e.target.value)}
            placeholder="예: 추천 코드 버튼을 찾기 어려웠다"
            className={`${inputClass} min-h-21 resize-y`}
          />
          <label
            htmlFor="survey-wish"
            className="text-sm font-medium text-ink-2"
          >
            있었으면 하는 기능
          </label>
          <textarea
            id="survey-wish"
            value={wish}
            onChange={(e) => setWish(e.target.value)}
            placeholder="예: Python 코드도 점검해 줬으면"
            className={`${inputClass} min-h-21 resize-y`}
          />
        </fieldset>

        <div className="flex flex-wrap items-center gap-3">
          <Button type="submit">응답 만들기</Button>
          <output aria-live="polite" className="text-sm text-sev-high">
            {formStatus}
          </output>
        </div>
      </form>

      {result ? (
        <div className="mt-6 grid gap-2.5">
          <label htmlFor="survey-result" className="text-sm">
            <b>정리된 응답</b> — 복사해서 보내 주세요
          </label>
          <textarea
            id="survey-result"
            ref={resultText}
            readOnly
            value={result.text}
            className={`${inputClass} min-h-55 resize-y font-mono text-[13px] leading-6`}
          />
          <div className="flex flex-wrap items-center gap-3">
            <Button type="button" onClick={onCopy}>
              응답 복사
            </Button>
            <output aria-live="polite" className="text-sm text-accent">
              {copyStatus}
            </output>
          </div>
        </div>
      ) : null}
    </>
  );
}
