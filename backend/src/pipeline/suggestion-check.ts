/**
 * 추천 코드 재검사: 추천 코드를 원래 파일의 취약 구간에 실제로 끼워 넣고 같은 규칙으로 다시 분석한다.
 * 구문 검사(checkSyntax)는 추천 코드만 따로 보므로, "넣으면 파일이 깨지는지"와 "넣어도 같은 취약점이 남는지"는 여기서 본다.
 */
import { analyzeSource } from '../scanner/analyzer.js';
import type { Language } from '../scanner/languages.js';
import type { RuleCode } from '../scanner/rules.js';
import { checkSyntax } from './ai-verifier.js';

export interface RecheckTarget {
  path: string;
  language: Language;
  /** 분석에 쓴 원문 */
  content: string;
  ruleCode: RuleCode;
  startLine: number;
  endLine: number;
}

/** Babel 과 같은 줄 구분 (\r\n·\n·\r·U+2028·U+2029) — 탐지 결과의 줄 번호와 맞춘다. */
const LINE_BREAK = /\r\n|[\n\r\p{Zl}\p{Zp}]/u;

/**
 * 파일 전체 구문 오류. 분석기는 오류 복구 모드라 함수 안의 import 같은 오류도 넘어가므로,
 * JS·TS 는 복구 없이 엄격하게 파싱하고 그 밖(HTML 등)은 분석기 기준으로 본다.
 */
function fileSyntaxError(target: RecheckTarget, content: string): string | null {
  if (target.language === 'javascript' || target.language === 'typescript') {
    return checkSyntax(content, target.path, target.language);
  }
  return analyzeSource(target.path, content, target.language).parseError;
}

/** 문제가 없으면 null, 있으면 사용자에게 보여 줄 사유 */
export function recheckSuggestion(target: RecheckTarget, code: string): string | null {
  const lines = target.content.split(LINE_BREAK);
  const inserted = code.split(/\r?\n/);
  const patched = [...lines.slice(0, target.startLine - 1), ...inserted, ...lines.slice(target.endLine)].join('\n');
  const newEnd = target.startLine + inserted.length - 1;

  const broken = fileSyntaxError(target, patched);
  if (broken && !fileSyntaxError(target, target.content)) {
    return `추천 코드를 ${target.startLine}~${target.endLine}행에 넣으면 파일 구문이 깨집니다: ${broken}`.slice(0, 300);
  }
  const result = analyzeSource(target.path, patched, target.language);
  const remaining = result.findings.find(
    (f) => f.ruleCode === target.ruleCode && f.startLine <= newEnd && f.endLine >= target.startLine,
  );
  return remaining
    ? `추천 코드를 넣어 다시 분석해도 같은 취약점(${target.ruleCode})이 탐지됩니다: ${remaining.message}`.slice(0, 300)
    : null;
}
