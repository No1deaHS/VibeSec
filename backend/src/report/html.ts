/**
 * HTML 보고서: 브라우저에서 바로 열거나 인쇄해 PDF 로 저장할 수 있는 단일 파일.
 * - 코드·메시지 등 모든 값은 이스케이프하고, 스크립트는 넣지 않는다 (CSP 로 실행도 막음).
 * - 비밀번호·키 값은 저장 단계에서 이미 가려진 스니펫만 쓴다.
 */
import { findRule, OWASP_NAMES, type OwaspCategory, RULES, SEVERITIES, type Severity } from '../scanner/rules.js';
import { isOpen, type ReportData, type ReportFinding } from './data.js';

const SEVERITY_LABEL: Record<Severity, string> = { CRITICAL: '치명', HIGH: '높음', MEDIUM: '보통', LOW: '낮음' };
const VERDICT_LABEL = { CONFIRMED: 'AI 확인', REJECTED: 'AI 오탐 판정', UNVERIFIED: 'AI 미검증' } as const;
const FILE_STATUS: Record<string, string> = {
  ANALYZED: '분석',
  SKIPPED: '제외',
  FAILED: '분석 실패',
  PENDING: '대기',
};
const ESCAPES: Record<string, string> = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };

export const escapeHtml = (value: string | number | null | undefined) =>
  String(value ?? '').replace(/[&<>"']/g, (c) => ESCAPES[c] ?? c);

const dateTime = new Intl.DateTimeFormat('ko-KR', { dateStyle: 'long', timeStyle: 'short', timeZone: 'Asia/Seoul' });
const formatDate = (date: Date | null) => (date ? `${dateTime.format(date)} (KST)` : '-');

function grade(score: number | null): string {
  if (score === null) return '-';
  if (score >= 90) return '양호';
  if (score >= 70) return '주의';
  if (score >= 40) return '위험';
  return '심각';
}

/** 가이드 Markdown 의 "## 체크리스트" 항목만 꺼내 인라인 코드(`x`)를 살려 보여 준다. */
function checklist(guideMd: string): string[] {
  const section = guideMd.split(/^## 체크리스트\s*$/m)[1] ?? '';
  return section
    .split('\n')
    .map((line) => line.trim())
    .filter((line) => line.startsWith('- '))
    .map((line) => escapeHtml(line.slice(2)).replace(/`([^`]+)`/g, '<code>$1</code>'));
}

function numberedCode(code: string, firstLine: number): string {
  return code
    .split('\n')
    .map((line, i) => `<span class="ln">${line === '…' ? '' : firstLine + i}</span>${escapeHtml(line) || ' '}`)
    .join('\n');
}

function findingArticle(f: ReportFinding, index: number): string {
  const rule = findRule(f.ruleCode);
  const location = `${f.path}:${f.startLine}${f.endLine !== f.startLine ? `-${f.endLine}` : ''}`;
  const items = rule ? checklist(rule.guideMd) : [];
  const suggestion = f.suggestedCode
    ? `<h4>추천 수정 코드 <small>${f.suggestionStatus === 'VALID' ? '구문 검증 통과' : '구문 검증 실패 — 참고용'}</small></h4>
  <pre class="code fix">${escapeHtml(f.suggestedCode)}</pre>`
    : '';
  return `
<article class="finding">
  <h3><span class="sev sev-${f.severity.toLowerCase()}">${SEVERITY_LABEL[f.severity]}</span>${index}. ${escapeHtml(rule?.name ?? f.ruleCode)} <small>${escapeHtml(f.ruleCode)}</small></h3>
  <p class="meta">${escapeHtml(location)}${rule ? ` · OWASP ${rule.owasp} ${escapeHtml(OWASP_NAMES[rule.owasp])} · ${rule.cwe}` : ''}</p>
  <p>${escapeHtml(f.message)}</p>
  <p class="verdict"><b>${VERDICT_LABEL[f.aiVerdict]}</b>${f.aiExplanation ? ` — ${escapeHtml(f.aiExplanation)}` : ''}</p>
  <h4>취약 코드</h4>
  <pre class="code">${numberedCode(f.codeSnippet, f.startLine)}</pre>
  ${suggestion}
  ${items.length ? `<h4>개선 체크리스트</h4><ul>${items.map((item) => `<li>${item}</li>`).join('')}</ul>` : ''}
</article>`;
}

export function toHtmlReport(data: ReportData): string {
  const { scan, files, findings } = data;
  const open = findings.filter(isOpen);
  const excluded = findings.filter((f) => !isOpen(f));
  const models = [...new Set(findings.map((f) => f.aiModel).filter((m): m is string => Boolean(m)))];
  const analyzed = files.filter((f) => f.status === 'ANALYZED').length;

  const byOwasp = new Map<OwaspCategory, number>();
  const byRule = new Map<string, number>();
  for (const f of open) {
    const rule = findRule(f.ruleCode);
    if (rule) byOwasp.set(rule.owasp, (byOwasp.get(rule.owasp) ?? 0) + 1);
    byRule.set(f.ruleCode, (byRule.get(f.ruleCode) ?? 0) + 1);
  }
  const owaspRows = [...byOwasp]
    .sort((a, b) => a[0].localeCompare(b[0]))
    .map(([code, count]) => `<tr><td>${code} ${escapeHtml(OWASP_NAMES[code])}</td><td class="num">${count}</td></tr>`)
    .join('');
  const ruleRows = RULES.filter((rule) => byRule.has(rule.code))
    .map(
      (rule) =>
        `<tr><td>${escapeHtml(rule.name)} <small>${rule.code}</small></td><td>${SEVERITY_LABEL[rule.severity]}</td><td class="num">${byRule.get(rule.code)}</td></tr>`,
    )
    .join('');
  const severityLine = SEVERITIES.map(
    (s) => `${SEVERITY_LABEL[s]} ${scan.counts[s.toLowerCase() as keyof typeof scan.counts]}`,
  ).join(' · ');
  const excludedRows = excluded
    .map((f) => {
      const reason =
        f.status === 'FALSE_POSITIVE'
          ? '사용자 오탐 신고'
          : `AI 오탐 판정${f.aiExplanation ? ` — ${escapeHtml(f.aiExplanation)}` : ''}`;
      return `<tr><td>${escapeHtml(`${f.path}:${f.startLine}`)}</td><td>${escapeHtml(findRule(f.ruleCode)?.name ?? f.ruleCode)}</td><td>${reason}</td></tr>`;
    })
    .join('');
  const fileRows = files
    .map(
      (f) =>
        `<tr><td>${escapeHtml(f.path)}</td><td>${escapeHtml(f.language)}</td><td>${FILE_STATUS[f.status] ?? escapeHtml(f.status)}${f.skipReason ? ` <small>${escapeHtml(f.skipReason)}</small>` : ''}</td></tr>`,
    )
    .join('');

  return `<!doctype html>
<html lang="ko">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<meta name="referrer" content="no-referrer">
<title>VibeSec 보안 점검 보고서 — ${escapeHtml(scan.name)}</title>
<style>
  :root { --ink:#1f2328; --ink2:#57606a; --line:#d0d7de; --plane:#f6f8fa;
          --critical:#b42318; --high:#c2410c; --medium:#a16207; --low:#475467; }
  * { box-sizing: border-box; }
  body { margin: 0 auto; max-width: 960px; padding: 32px 24px; color: var(--ink); background: #fff;
         font: 14px/1.6 -apple-system, "Segoe UI", "Malgun Gothic", "Apple SD Gothic Neo", sans-serif; }
  h1 { font-size: 24px; margin: 0 0 4px; }
  h2 { font-size: 18px; margin: 32px 0 12px; border-bottom: 1px solid var(--line); padding-bottom: 6px; }
  h3 { font-size: 15px; margin: 0 0 4px; } h4 { font-size: 13px; margin: 14px 0 6px; color: var(--ink2); }
  small { color: var(--ink2); font-weight: normal; } .meta { color: var(--ink2); margin: 0 0 8px; font-size: 13px; }
  .summary { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 12px; margin-top: 16px; }
  .card { border: 1px solid var(--line); border-radius: 8px; padding: 12px 14px; }
  .card .value { font-size: 26px; font-weight: 600; } .card .label { color: var(--ink2); font-size: 12px; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th, td { text-align: left; padding: 6px 8px; border-bottom: 1px solid var(--line); vertical-align: top; }
  th { color: var(--ink2); font-weight: 600; } .num { text-align: right; font-variant-numeric: tabular-nums; }
  .finding { border: 1px solid var(--line); border-radius: 8px; padding: 14px 16px; margin: 0 0 14px; break-inside: avoid; }
  .sev { display: inline-block; font-size: 12px; padding: 1px 8px; border-radius: 999px; color: #fff; margin-right: 6px; }
  .sev-critical { background: var(--critical); } .sev-high { background: var(--high); }
  .sev-medium { background: var(--medium); } .sev-low { background: var(--low); }
  .verdict { background: var(--plane); border-radius: 6px; padding: 8px 10px; }
  pre.code { background: var(--plane); border: 1px solid var(--line); border-radius: 6px; padding: 10px 12px; margin: 0;
             font: 12px/1.5 ui-monospace, Consolas, "D2Coding", monospace; white-space: pre-wrap; word-break: break-all; }
  pre.fix { border-color: #9cc3a5; background: #f0f8f2; }
  .ln { display: inline-block; width: 3.2em; color: var(--ink2); user-select: none; }
  code { font: 12px ui-monospace, Consolas, monospace; background: var(--plane); padding: 0 4px; border-radius: 4px; }
  ul { margin: 4px 0; padding-left: 20px; } .muted { color: var(--ink2); }
  footer { margin-top: 32px; color: var(--ink2); font-size: 12px; border-top: 1px solid var(--line); padding-top: 12px; }
  @media print { body { padding: 0; max-width: none; } h2 { break-after: avoid; } }
</style>
</head>
<body>
<header>
  <p class="muted">VibeSec 보안 점검 보고서</p>
  <h1>${escapeHtml(scan.name)}</h1>
  <p class="meta">${scan.projectName ? `프로젝트 ${escapeHtml(scan.projectName)} · ` : ''}점검 완료 ${formatDate(scan.finishedAt)} · 보고서 생성 ${formatDate(data.generatedAt)}</p>
  <div class="summary">
    <div class="card"><div class="label">보안 점수</div><div class="value">${scan.score ?? '-'}<small> / 100 · ${grade(scan.score)}</small></div></div>
    <div class="card"><div class="label">미해결 취약점</div><div class="value">${open.length}<small>건</small></div><div class="label">${severityLine}</div></div>
    <div class="card"><div class="label">분석 파일</div><div class="value">${analyzed}<small> / ${files.length}개</small></div></div>
    <div class="card"><div class="label">AI 검증 모델</div><div class="value" style="font-size:15px">${models.length ? escapeHtml(models.join(', ')) : scan.aiEnabled ? '미사용' : '사용 안 함 (사용자 선택)'}</div></div>
  </div>
</header>

<section>
  <h2>한눈에 보기</h2>
  ${
    open.length
      ? `<table><thead><tr><th>OWASP Top 10 (2021)</th><th class="num">건수</th></tr></thead><tbody>${owaspRows}</tbody></table>
  <br><table><thead><tr><th>탐지 규칙</th><th>기본 심각도</th><th class="num">건수</th></tr></thead><tbody>${ruleRows}</tbody></table>`
      : '<p>미해결 취약점이 없습니다.</p>'
  }
</section>

<section>
  <h2>취약점 상세 (${open.length}건, 심각도 순)</h2>
  ${open.map((f, i) => findingArticle(f, i + 1)).join('') || '<p class="muted">없음</p>'}
</section>
${
  excluded.length
    ? `
<section>
  <h2>점수에서 제외한 항목 (${excluded.length}건)</h2>
  <table><thead><tr><th>위치</th><th>규칙</th><th>사유</th></tr></thead><tbody>${excludedRows}</tbody></table>
</section>`
    : ''
}

<section>
  <h2>분석 대상 파일 (${files.length}개)</h2>
  <table><thead><tr><th>경로</th><th>언어</th><th>상태</th></tr></thead><tbody>${fileRows}</tbody></table>
</section>

<section>
  <h2>점검 방법과 한계</h2>
  <ul>
    <li>Babel AST 기반 탐지 규칙 ${RULES.length}종(OWASP Top 10 2021 매핑)으로 후보를 찾고, AI 가 실제 취약 여부와 수정 코드를 검증했습니다. 추천 코드는 구문 검증을 거쳤지만 동작은 직접 확인하세요.</li>
    <li>보안 점수 = 100 − (치명×10 + 높음×5 + 보통×2 + 낮음×0.5). AI 오탐 판정과 사용자 오탐 신고는 제외합니다.</li>
    <li>정적 분석이라 실행 환경 설정·인증 흐름·의존성 취약점(구버전 라이브러리)·여러 파일에 걸친 입력 흐름은 일부만 확인합니다. 이 보고서는 전문 보안 감사를 대신하지 않습니다.</li>
    <li>비밀번호·API 키 값은 보고서에 싣기 전에 가렸습니다(****).</li>
  </ul>
</section>

<footer>VibeSec 이 자동 생성한 보고서입니다 · 스캔 #${scan.id}</footer>
</body>
</html>
`;
}
