import { maskSecrets } from './secrets.js';

const MAX_SNIPPET_LINES = 15;
/** 한 줄이 아주 긴 파일(번들·한 줄짜리 데이터)에서 저장 크기와 마스킹 비용이 커지지 않도록 줄 길이를 자른다. */
const MAX_LINE_CHARS = 400;

function splitLines(content: string): string[] {
  return content
    .split(/\r?\n/)
    .map((line) => (line.length > MAX_LINE_CHARS ? `${line.slice(0, MAX_LINE_CHARS)}…` : line));
}

/** 취약 구간 코드 (시크릿 마스킹, 최대 15줄) */
export function extractSnippet(content: string, startLine: number, endLine: number): string {
  const lines = splitLines(content).slice(startLine - 1, endLine);
  const clipped = lines.length > MAX_SNIPPET_LINES ? [...lines.slice(0, MAX_SNIPPET_LINES), '…'] : lines;
  return maskSecrets(clipped.join('\n'));
}

/** AI 검증용 주변 문맥: 줄 번호를 붙이고 시크릿을 가린다. */
export function extractContext(content: string, startLine: number, endLine: number, radius = 12): string {
  const lines = splitLines(content);
  const from = Math.max(1, startLine - radius);
  const to = Math.min(lines.length, endLine + radius);
  const width = String(to).length;
  // 줄 번호를 붙이기 전에 원래 줄 그대로 마스킹해야 "KEY=값" 같은 줄 시작 패턴이 맞는다.
  const masked = maskSecrets(lines.slice(from - 1, to).join('\n')).split('\n');
  const numbered: string[] = [];
  for (let n = from; n <= to; n++) {
    const marker = n >= startLine && n <= endLine ? '>' : ' ';
    numbered.push(`${marker}${String(n).padStart(width, ' ')} | ${masked[n - from] ?? ''}`);
  }
  return numbered.join('\n');
}
