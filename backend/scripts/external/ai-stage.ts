/**
 * 외부 검증의 AI 단계 (npm run validate:external -- --ai).
 * 정적 탐지를 서비스 워커(src/pipeline/process-scan.ts)와 같은 방식으로 AI 검증기에 보낸다:
 * - 시크릿을 가린 취약 구간·주변 문맥, 입력이 같은 탐지는 한 묶음으로 한 번만 부른다(aiInputKey)
 * - 추천 코드 재검사, 심각도·신뢰도 순으로 상한까지만, 동시 3개
 * - 외부 데이터로 판정하는 규칙(의존성)은 코드만 보는 AI 가 판단할 수 없어 보내지 않는다
 * 받은 판정은 모델별로 저장해 두고, 다시 실행하면 같은 입력은 다시 부르지 않는다 (판정을 받지 못한 UNVERIFIED 만 다시 부름).
 */
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import Anthropic from '@anthropic-ai/sdk';
import {
  type AiCompletionRequest,
  type AiModelClient,
  type AiVerifier,
  buildPrompt,
  SYSTEM_PROMPT,
  type VerifyInput,
  type VerifyResult,
} from '../../src/pipeline/ai-verifier.js';
import type { AiUsage } from '../../src/pipeline/claude-client.js';
import { aiInputKey } from '../../src/pipeline/process-scan.js';
import { recheckSuggestion } from '../../src/pipeline/suggestion-check.js';
import type { Finding } from '../../src/scanner/analyzer.js';
import type { Language } from '../../src/scanner/languages.js';
import { getRule, SEVERITY_RANK } from '../../src/scanner/rules.js';
import { extractContext, extractSnippet } from '../../src/scanner/snippet.js';

export interface AiFinding extends Finding {
  project: string;
  path: string;
  language: Language;
}

/** AI 를 한 번(재요청 포함 최대 2번) 부르는 단위: 입력이 같은 탐지 묶음 */
export interface AiTarget {
  key: string;
  input: VerifyInput;
  lead: AiFinding;
  members: AiFinding[];
}

const CONFIDENCE_RANK = { HIGH: 0, MEDIUM: 1, LOW: 2 } as const;

/** 탐지를 워커와 같은 기준으로 묶는다. 우선순위(심각도 → 신뢰도) 순으로 넣으므로 묶음도 그 순서다. */
export function planAiTargets(findings: AiFinding[], contentOf: (f: AiFinding) => string): AiTarget[] {
  const groups = new Map<string, AiTarget>();
  const reviewable = findings
    .filter((f) => !getRule(f.ruleCode).external)
    .sort(
      (a, b) =>
        SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity] ||
        CONFIDENCE_RANK[a.confidence] - CONFIDENCE_RANK[b.confidence],
    );
  for (const f of reviewable) {
    const content = contentOf(f);
    const snippet = extractSnippet(content, f.startLine, f.endLine);
    const context = extractContext(content, f.startLine, f.endLine);
    const key = aiInputKey({ ...f, snippet, context });
    const group = groups.get(key);
    if (group) {
      group.members.push(f);
      continue;
    }
    const input: VerifyInput = {
      ruleCode: f.ruleCode,
      path: f.path,
      language: f.language,
      startLine: f.startLine,
      endLine: f.endLine,
      message: f.message,
      snippet,
      context,
      recheck: (code) =>
        recheckSuggestion(
          {
            path: f.path,
            language: f.language,
            content,
            ruleCode: f.ruleCode,
            startLine: f.startLine,
            endLine: f.endLine,
          },
          code,
        ),
    };
    groups.set(key, { key, input, lead: f, members: [f] });
  }
  return [...groups.values()];
}

/**
 * 실측 보정 배수: 한글 1자 = 1토큰, 나머지 3자 = 1토큰으로 센 값보다 실제 입력이 약 1.8배였다
 * (2026-11-25 claude-opus-5-5, 요청 139회 평균 약 1,550 토큰. 구조화 출력 스키마 등 요청에 붙는 몫 포함).
 */
const INPUT_CALIBRATION = 1.8;

/** 묶음 하나의 첫 요청 입력 토큰 어림값 (시스템 프롬프트 + 프롬프트, 실측 보정 포함) */
export function estimateInputTokens(target: AiTarget): number {
  const text = SYSTEM_PROMPT + buildPrompt(target.input, null);
  const hangul = text.match(/[가-힣]/g)?.length ?? 0;
  return Math.ceil((hangul + (text.length - hangul) / 3) * INPUT_CALIBRATION);
}

const MAX_FAILURE_STREAK = 6;

/**
 * 요청 수·실패 수·실제 토큰 사용량을 세는 모델 클라이언트 래퍼.
 * 키가 틀렸거나 권한·모델이 없거나 연속으로 실패하면 남은 묶음도 실패할 것이므로 멈출 이유(stopReason)를 남긴다.
 */
export class MeteredClient implements AiModelClient {
  requests = 0;
  failures = 0;
  inputTokens = 0;
  outputTokens = 0;
  stopReason: string | null = null;
  private streak = 0;
  private readonly inner: AiModelClient;

  constructor(makeInner: (onUsage: (usage: AiUsage) => void) => AiModelClient) {
    this.inner = makeInner((usage) => {
      this.inputTokens += usage.inputTokens;
      this.outputTokens += usage.outputTokens;
    });
  }

  get model(): string {
    return this.inner.model;
  }

  async complete(request: AiCompletionRequest): Promise<string> {
    this.requests++;
    try {
      const text = await this.inner.complete(request);
      this.streak = 0;
      return text;
    } catch (error) {
      this.failures++;
      this.streak++;
      if (error instanceof Anthropic.AuthenticationError) this.stopReason ??= 'API 키 인증 실패 (401)';
      else if (error instanceof Anthropic.PermissionDeniedError) this.stopReason ??= '권한 없음 (403)';
      else if (error instanceof Anthropic.NotFoundError) this.stopReason ??= `모델을 찾을 수 없음 (404, ${this.model})`;
      else if (this.streak >= MAX_FAILURE_STREAK) {
        this.stopReason ??= `연속 ${MAX_FAILURE_STREAK}회 실패 — 마지막 오류: ${(error as Error).message.slice(0, 160)}`;
      }
      throw error;
    }
  }
}

/** 묶음마다 AI 검증기를 부른다. 결과가 없는 묶음은 상한 밖이거나 중간에 멈춘 것이다. */
export async function runAiTargets(
  targets: AiTarget[],
  verifier: AiVerifier,
  client: MeteredClient,
  { concurrency = 3, onProgress }: { concurrency?: number; onProgress?: (done: number, total: number) => void } = {},
): Promise<Map<string, VerifyResult>> {
  const results = new Map<string, VerifyResult>();
  let next = 0;
  let done = 0;
  const worker = async () => {
    while (next < targets.length && !client.stopReason) {
      const target = targets[next++] as AiTarget;
      const result = await verifier.verify(target.input, target.lead.severity);
      // 멈춘 원인(인증 실패 등)으로 받은 UNVERIFIED 는 모델의 판정이 아니므로 남기지 않는다.
      if (result.verdict !== 'UNVERIFIED' || !client.stopReason) results.set(target.key, result);
      onProgress?.(++done, targets.length);
    }
  };
  await Promise.all(Array.from({ length: Math.min(concurrency, targets.length) }, worker));
  return results;
}

/** 탐지 하나의 AI 판정. NOT_CALLED: 상한 밖이거나 중간에 멈춰 부르지 않음, NOT_SENT: 의존성처럼 보내지 않는 규칙 */
export type StageVerdict = VerifyResult['verdict'] | 'NOT_CALLED' | 'NOT_SENT';

export function aiVerdictOf(
  f: AiFinding,
  targets: AiTarget[],
  results: Map<string, VerifyResult>,
): { verdict: StageVerdict; result: VerifyResult | null; order: number | null } {
  const index = targets.findIndex((t) => t.members.includes(f));
  if (index < 0) return { verdict: 'NOT_SENT', result: null, order: null };
  const result = results.get((targets[index] as AiTarget).key) ?? null;
  return { verdict: result ? result.verdict : 'NOT_CALLED', result, order: index + 1 };
}

interface VerdictCacheFile {
  model: string;
  savedAt: string;
  results: Record<string, VerifyResult>;
}

/**
 * 이전 실행의 판정. 모델이 다르면 쓰지 않고, 판정을 받지 못한 UNVERIFIED 만 다시 부른다.
 * 워커는 재검사에 실패한 추천 코드(INVALID)도 다시 받지만, 측정에는 판정(CONFIRMED·REJECTED)만 필요하므로 재사용한다.
 */
export function loadVerdictCache(file: string, model: string): Map<string, VerifyResult> {
  if (!existsSync(file)) return new Map();
  try {
    const saved = JSON.parse(readFileSync(file, 'utf8')) as VerdictCacheFile;
    if (saved.model !== model) return new Map();
    return new Map(Object.entries(saved.results).filter(([, r]) => r.verdict !== 'UNVERIFIED'));
  } catch {
    return new Map(); // 깨진 파일은 무시하고 다시 부른다
  }
}

export function saveVerdictCache(file: string, model: string, results: Map<string, VerifyResult>): void {
  const body: VerdictCacheFile = { model, savedAt: new Date().toISOString(), results: Object.fromEntries(results) };
  writeFileSync(file, `${JSON.stringify(body, null, 2)}\n`);
}
