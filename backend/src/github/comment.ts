/**
 * PR 코멘트 본문.
 * 공개 저장소의 PR 코멘트는 누구나 볼 수 있으므로 코드·탐지 메시지는 넣지 않고 점수·개수·규칙·위치만 쓴다.
 * 파일 경로는 포크 PR 이 정할 수 있는 값이라 Markdown 이 깨지거나 멘션이 걸리지 않게 코드 표기 안에 넣는다.
 */
import { findRule } from '../scanner/rules.js';

/** 우리 코멘트를 찾는 숨은 표식 (GitHub 화면에는 보이지 않음) */
export const COMMENT_MARKER = '<!-- vibesec:pr-scan -->';

const HEADER = '### 🛡️ VibeSec 보안 점검';

const SEVERITY_LABEL: Record<string, string> = {
  CRITICAL: '🔴 Critical',
  HIGH: '🟠 High',
  MEDIUM: '🟡 Medium',
  LOW: '🔵 Low',
};

export interface CommentFinding {
  ruleCode: string;
  severity: string;
  path: string;
  line: number;
}

export interface ScanCommentInput {
  status: 'COMPLETED' | 'FAILED';
  score: number | null;
  counts: { critical: number; high: number; medium: number; low: number };
  headSha: string;
  /** 분석한 파일 수 (건너뛴 파일 제외) */
  analyzedFiles: number;
  /** PR 의 변경 파일 수 (삭제 제외, 개수 제한으로 잘렸으면 잘린 뒤 수) */
  changedFiles: number;
  truncated: boolean;
  maxFiles: number;
  /** 심각도 순 상위 몇 건 */
  top: CommentFinding[];
  resultUrl: string;
  aiEnabled: boolean;
}

export function scoreGrade(score: number): string {
  if (score >= 90) return '양호';
  if (score >= 70) return '주의';
  if (score >= 40) return '위험';
  return '심각';
}

/** 코드 표기(`…`) 안에 안전하게 넣을 문자열: 백틱·줄바꿈·제어 문자를 없애고 길이를 줄인다. */
export function inlineCode(value: string, max = 120): string {
  // biome-ignore lint/suspicious/noControlCharactersInRegex: 제어 문자 제거가 목적
  let text = value.replace(/[\u0000-\u001f\u007f`]/g, "'");
  if (text.length > max) text = `…${text.slice(text.length - max + 1)}`;
  return `\`${text}\``;
}

const shortSha = (sha: string) => sha.slice(0, 7);

export function renderScanComment(input: ScanCommentInput): string {
  const lines = [COMMENT_MARKER, HEADER, ''];
  if (input.status === 'FAILED' || input.score === null) {
    lines.push(`⚠️ 커밋 ${inlineCode(shortSha(input.headSha))} 분석 중 오류가 발생했습니다.`);
    lines.push('', `[VibeSec 에서 결과 보기](${input.resultUrl})`);
    return lines.join('\n');
  }

  const { counts } = input;
  const total = counts.critical + counts.high + counts.medium + counts.low;
  lines.push(
    `**보안 점수 ${input.score}점 (${scoreGrade(input.score)})** · 커밋 ${inlineCode(shortSha(input.headSha))}`,
    '',
    '| Critical | High | Medium | Low |',
    '|:-:|:-:|:-:|:-:|',
    `| ${counts.critical} | ${counts.high} | ${counts.medium} | ${counts.low} |`,
    '',
  );
  if (total === 0) {
    lines.push('발견된 취약점이 없습니다. ✅');
  } else {
    lines.push(`**주요 취약점** (${total}건 중 ${input.top.length}건)`);
    for (const finding of input.top) {
      const name = findRule(finding.ruleCode)?.name ?? finding.ruleCode;
      const severity = SEVERITY_LABEL[finding.severity] ?? finding.severity;
      lines.push(`- ${severity} · ${name} (${finding.ruleCode}) — ${inlineCode(`${finding.path}:${finding.line}`)}`);
    }
  }
  lines.push(
    '',
    `[VibeSec 에서 결과 보기](${input.resultUrl}) · 이 저장소를 연결한 VibeSec 계정으로 로그인해야 열립니다.`,
    '',
  );
  const notes = [
    `이 PR 에서 바뀐 파일 ${input.changedFiles}개 중 ${input.analyzedFiles}개를 분석했습니다 (${
      input.aiEnabled ? 'AI 검증 사용' : 'AI 검증 없이 정적 분석만'
    }).`,
  ];
  if (input.truncated) notes.push(`변경 파일이 많아 처음 ${input.maxFiles}개만 확인했습니다.`);
  notes.push('커밋을 추가하면 이 코멘트를 새 결과로 고칩니다.');
  lines.push(`<sub>${notes.join(' ')}</sub>`);
  return lines.join('\n');
}

/** 스캔하지 않고 알려 줄 때 (분석할 파일 없음, 시간당 한도 초과) */
export function renderNoticeComment(message: string, headSha: string): string {
  return [COMMENT_MARKER, HEADER, '', `${message} (커밋 ${inlineCode(shortSha(headSha))})`].join('\n');
}
