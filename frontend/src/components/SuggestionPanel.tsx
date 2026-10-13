"use client";

import { type FormEvent, useCallback, useEffect, useState } from "react";
import { DiffView } from "@/components/DiffView";
import { Button, ErrorBox, inputClass } from "@/components/ui";
import { ApiError } from "@/lib/api";
import { useApi } from "@/lib/auth";
import type {
  Suggestion,
  SuggestionVersionStatus,
  VulnerabilityDetail,
} from "@/lib/types";

/** 백엔드 MAX_SUGGESTION_VERSIONS 와 맞춘다 */
const MAX_VERSIONS = 5;

const STATUS_TEXT: Record<SuggestionVersionStatus, string> = {
  PENDING: "만드는 중…",
  VALID: "구문 통과",
  INVALID: "구문 오류",
  NONE: "코드 없음",
  FAILED: "생성 실패",
};

/**
 * 리팩토링 추천: 버전 탭(1번 = 스캔 때 추천)·원본 ↔ 추천 비교·다른 추천 받기.
 * 탭을 고르면 그 버전이 "지금 보여 주는 버전"이 되어 채택 버튼도 그 버전에 적용된다.
 */
export function SuggestionPanel({
  vuln,
  onChange,
}: {
  vuln: VulnerabilityDetail;
  onChange: (next: VulnerabilityDetail) => void;
}) {
  const api = useApi();
  const [versions, setVersions] = useState<Suggestion[] | null>(null);
  const [hint, setHint] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    const { data } = await api<Suggestion[]>(
      `/vulnerabilities/${vuln.id}/suggestions`,
    );
    setVersions(data);
    return data;
  }, [api, vuln.id]);

  useEffect(() => {
    load().catch((e) =>
      setError(
        e instanceof ApiError ? e.message : "추천 목록을 불러오지 못했습니다",
      ),
    );
  }, [load]);

  // 만드는 중인 버전이 있으면 끝날 때까지 2초마다 다시 확인한다.
  const pending = versions?.some((v) => v.status === "PENDING") ?? false;
  useEffect(() => {
    if (!pending) return;
    const timer = setInterval(async () => {
      try {
        const data = await load();
        if (!data.some((v) => v.status === "PENDING")) {
          const { data: detail } = await api<VulnerabilityDetail>(
            `/vulnerabilities/${vuln.id}`,
          );
          onChange(detail);
        }
      } catch {
        // 다음 주기에 다시 시도
      }
    }, 2000);
    return () => clearInterval(timer);
  }, [pending, load, api, vuln.id, onChange]);

  async function select(version: Suggestion) {
    if (version.current || !version.code || busy) return;
    setBusy(true);
    setError(null);
    try {
      const { data } = await api<VulnerabilityDetail>(
        `/vulnerabilities/${vuln.id}`,
        { method: "PATCH", body: { suggestionVersion: version.version } },
      );
      onChange(data);
      await load();
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "버전을 바꾸지 못했습니다");
    } finally {
      setBusy(false);
    }
  }

  async function regenerate(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await api(`/vulnerabilities/${vuln.id}/suggestions`, {
        method: "POST",
        body: hint.trim() ? { hint: hint.trim() } : {},
      });
      setHint("");
      await load();
    } catch (e) {
      setError(
        e instanceof ApiError ? e.message : "추천을 다시 만들지 못했습니다",
      );
    } finally {
      setBusy(false);
    }
  }

  const shown = versions?.find((v) => v.current) ?? null;
  const latest = versions?.[0];
  const canRegenerate =
    versions !== null && versions.length < MAX_VERSIONS && !pending;

  return (
    <div className="space-y-3">
      {versions && versions.length > 0 ? (
        <div
          role="tablist"
          aria-label="추천 버전"
          className="flex flex-wrap gap-2 text-sm"
        >
          {[...versions].reverse().map((v) => (
            <button
              key={v.version}
              type="button"
              role="tab"
              aria-selected={v.current}
              disabled={busy || !v.code || v.status === "PENDING"}
              onClick={() => select(v)}
              title={v.hint ? `요청: ${v.hint}` : undefined}
              className={`rounded-md border px-3 py-1.5 disabled:cursor-not-allowed ${v.current ? "border-accent font-medium text-ink" : "border-line text-ink-2"}`}
            >
              {v.version}번 · {STATUS_TEXT[v.status]}
              {v.adopted ? " · 채택 기록" : ""}
            </button>
          ))}
        </div>
      ) : null}

      {!vuln.suggestedCode ? (
        <p className="text-sm text-ink-2">
          {vuln.aiVerdict === "UNVERIFIED"
            ? "AI 검증을 받지 못해 정적 분석 결과만 표시합니다. 아래에서 추천을 요청하거나 보안 가이드를 참고하세요."
            : "추천 코드가 없습니다."}
        </p>
      ) : (
        <>
          {vuln.suggestionStatus === "INVALID" ? (
            <p className="text-sm text-sev-high">
              ⚠ 추천 코드가 구문 검증을 통과하지 못했습니다:{" "}
              {vuln.suggestionError}
            </p>
          ) : (
            <p className="text-sm text-ink-2">
              ✓ 구문 검증을 통과한 추천 코드입니다.
            </p>
          )}
          <DiffView
            original={vuln.codeSnippet}
            suggested={vuln.suggestedCode}
          />
          {shown?.explanation && shown.version > 1 ? (
            <p className="text-sm leading-6 text-ink-2">{shown.explanation}</p>
          ) : null}
        </>
      )}

      {latest?.status === "FAILED" ? (
        <p className="text-sm text-sev-high">
          마지막 요청이 실패했습니다: {latest.error}
        </p>
      ) : null}

      <form
        onSubmit={regenerate}
        className="flex flex-wrap items-end gap-2 border-t border-line pt-3"
      >
        <label className="min-w-0 flex-1 text-sm">
          <span className="text-ink-2">
            다른 추천 받기 (선택: 원하는 수정 방향)
          </span>
          <input
            value={hint}
            onChange={(e) => setHint(e.target.value)}
            maxLength={200}
            placeholder="예: 외부 라이브러리 없이, 기존 함수 이름 유지"
            className={`${inputClass} mt-1`}
            disabled={!canRegenerate || busy}
          />
        </label>
        <Button type="submit" disabled={!canRegenerate || busy}>
          {pending ? "만드는 중…" : "다시 만들기"}
        </Button>
        <p className="w-full text-xs text-muted">
          {versions
            ? `${versions.length} / ${MAX_VERSIONS}개 사용 · 이전 추천과 다른 방식으로 만듭니다 (AI 호출 1회)`
            : "추천 목록을 불러오는 중…"}
        </p>
      </form>
      <ErrorBox message={error} />
    </div>
  );
}
