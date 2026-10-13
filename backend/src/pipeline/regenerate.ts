/**
 * 추천 재생성 (워커): API 가 만들어 둔 PENDING 버전을 AI 로 채운다.
 * 이전 버전의 코드와 사용자 요청(hint)을 함께 보내 다른 대안을 받는다.
 * 코드가 있는 결과(VALID·INVALID)면 그 버전을 "지금 보여 주는 버전"으로 바꾼다.
 */
import { type Db, withTransaction } from '../db/pool.js';
import type { Language } from '../scanner/languages.js';
import type { RuleCode, Severity } from '../scanner/rules.js';
import { extractContext, extractSnippet } from '../scanner/snippet.js';
import type { ProcessDeps } from './process-scan.js';
import { recheckSuggestion } from './suggestion-check.js';

interface PendingRow {
  id: number;
  version: number;
  hint: string | null;
  vulnerability_id: number;
  rule_code: RuleCode;
  severity: Severity;
  start_line: number;
  end_line: number;
  message: string;
  path: string;
  language: Language;
  content: string | null;
  ai_enabled: boolean;
}

async function markFailed(db: Db, id: number, reason: string): Promise<void> {
  await db.query(
    `UPDATE suggestions SET status = 'FAILED', error = $2, finished_at = now() WHERE id = $1 AND status = 'PENDING'`,
    [id, reason.slice(0, 500)],
  );
}

export async function regenerateSuggestion(suggestionId: number, deps: ProcessDeps): Promise<'DONE' | 'SKIPPED'> {
  const { db } = deps;
  const { rows } = await db.query<PendingRow>(
    `SELECT s.id, s.version, s.hint, v.id AS vulnerability_id, v.rule_code, v.severity, v.start_line, v.end_line,
            v.message, f.path, f.language, f.content, sc.ai_enabled
       FROM suggestions s
       JOIN vulnerabilities v ON v.id = s.vulnerability_id
       JOIN scan_files f ON f.id = v.scan_file_id
       JOIN scans sc ON sc.id = v.scan_id
      WHERE s.id = $1 AND s.status = 'PENDING'`,
    [suggestionId],
  );
  const pending = rows[0];
  if (!pending) return 'SKIPPED'; // 이미 처리됐거나 삭제됨
  if (!deps.verifier) {
    await markFailed(db, pending.id, 'AI 검증이 설정되지 않아 추천을 만들 수 없습니다');
    return 'DONE';
  }
  // API 가 이미 막지만, 사용자가 AI 검증을 끈 스캔의 코드는 어떤 경로로도 외부 AI 에 보내지 않는다.
  if (!pending.ai_enabled) {
    await markFailed(db, pending.id, 'AI 검증을 끄고 점검한 스캔이라 추천을 만들 수 없습니다');
    return 'DONE';
  }
  if (pending.content === null) {
    await markFailed(db, pending.id, '원문 보관 기간이 지나 추천을 다시 만들 수 없습니다');
    return 'DONE';
  }

  const previous = await db.query<{ code: string }>(
    `SELECT code FROM suggestions
      WHERE vulnerability_id = $1 AND version < $2 AND code IS NOT NULL
      ORDER BY version DESC LIMIT 3`,
    [pending.vulnerability_id, pending.version],
  );
  const content = pending.content;
  const result = await deps.verifier.verify(
    {
      ruleCode: pending.rule_code,
      path: pending.path,
      language: pending.language,
      startLine: pending.start_line,
      endLine: pending.end_line,
      message: pending.message,
      snippet: extractSnippet(content, pending.start_line, pending.end_line),
      context: extractContext(content, pending.start_line, pending.end_line),
      previousSuggestions: previous.rows.map((r) => r.code),
      hint: pending.hint ?? undefined,
      // 보관 원문은 시크릿이 가려져 있지만 줄 구조는 그대로라 같은 위치에 넣어 다시 검사할 수 있다.
      recheck: (code) =>
        recheckSuggestion(
          {
            path: pending.path,
            language: pending.language,
            content,
            ruleCode: pending.rule_code,
            startLine: pending.start_line,
            endLine: pending.end_line,
          },
          code,
        ),
    },
    pending.severity,
  );
  // 호출 실패·형식 오류는 예외로 알려 큐가 한 번 더 시도하게 한다.
  if (result.verdict === 'UNVERIFIED') throw new Error('AI 응답을 받지 못했습니다');

  await withTransaction(db, async (client) => {
    await client.query(
      `UPDATE suggestions
          SET status = $2, code = $3, explanation = $4, error = $5, model = $6, finished_at = now()
        WHERE id = $1`,
      [
        pending.id,
        result.suggestionStatus,
        result.suggestedCode,
        result.explanation,
        result.suggestionError,
        result.model,
      ],
    );
    // 코드가 있는 추천이면 지금 보여 주는 버전으로 바꾼다. (채택 기록은 채택한 버전 번호로 따로 남아 있다)
    if (result.suggestedCode) {
      await client.query(
        `UPDATE vulnerabilities
            SET suggested_code = $2, suggestion_status = $3, suggestion_error = $4, suggestion_version = $5
          WHERE id = $1`,
        [
          pending.vulnerability_id,
          result.suggestedCode,
          result.suggestionStatus,
          result.suggestionError,
          pending.version,
        ],
      );
    }
  });
  return 'DONE';
}

/** 마지막 시도까지 실패하면 FAILED 로 남겨 사용자가 다시 요청할 수 있게 한다. */
export const markSuggestionFailed = markFailed;
