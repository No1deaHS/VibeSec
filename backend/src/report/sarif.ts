/**
 * SARIF 2.1.0 보고서: GitHub Code Scanning·VS Code SARIF Viewer 에서 바로 열리는 표준 형식.
 * - 규칙의 security-severity 로 GitHub 심각도(9.0↑ 치명 · 7.0↑ 높음 · 4.0↑ 보통 · 그 아래 낮음)를 정한다.
 * - AI 오탐 판정·사용자 오탐 신고는 suppressions 로 표시한다 (GitHub 는 기본으로 숨김).
 * - 구문 검증을 통과한 추천 코드는 fixes 로 넣는다.
 */
import { createHash } from 'node:crypto';
import { RULES, type Severity } from '../scanner/rules.js';
import { isOpen, type ReportData, type ReportFinding } from './data.js';

const TOOL_VERSION = '0.1.0';

const LEVEL: Record<Severity, 'error' | 'warning' | 'note'> = {
  CRITICAL: 'error',
  HIGH: 'error',
  MEDIUM: 'warning',
  LOW: 'note',
};

const SECURITY_SEVERITY: Record<Severity, string> = { CRITICAL: '9.5', HIGH: '8.0', MEDIUM: '5.5', LOW: '3.0' };

/** 경로를 URI 참조로 (공백·한글은 퍼센트 인코딩, 구분자 / 는 유지) */
const toUri = (path: string) => path.split('/').map(encodeURIComponent).join('/');

/** 같은 규칙·파일·코드면 스캔이 달라도 같은 지문 → GitHub 가 같은 알림으로 이어 준다. */
function fingerprint(f: ReportFinding): string {
  const code = f.codeSnippet.replace(/\s+/g, ' ').trim();
  return createHash('sha256').update(`${f.ruleCode}\u0000${f.path}\u0000${code}`).digest('hex').slice(0, 16);
}

export function toSarif(data: ReportData) {
  const ruleIndex = new Map<string, number>(RULES.map((rule, index) => [rule.code, index]));
  const seen = new Map<string, number>();

  const results = data.findings.map((f) => {
    const hash = fingerprint(f);
    const occurrence = (seen.get(hash) ?? 0) + 1;
    seen.set(hash, occurrence);
    const artifactLocation = { uri: toUri(f.path), uriBaseId: '%SRCROOT%' };
    const suppression = !isOpen(f)
      ? {
          kind: 'external',
          status: 'accepted',
          justification:
            f.status === 'FALSE_POSITIVE'
              ? '사용자가 오탐으로 신고했습니다.'
              : `AI 검증에서 오탐으로 판정했습니다. ${f.aiExplanation ?? ''}`.trim(),
        }
      : null;
    return {
      ruleId: f.ruleCode,
      ...(ruleIndex.has(f.ruleCode) ? { ruleIndex: ruleIndex.get(f.ruleCode) } : {}),
      level: LEVEL[f.severity],
      message: { text: f.aiExplanation ? `${f.message} ${f.aiExplanation}` : f.message },
      locations: [
        {
          physicalLocation: {
            artifactLocation,
            region: {
              startLine: f.startLine,
              endLine: f.endLine,
              ...(f.startCol ? { startColumn: f.startCol } : {}),
              ...(f.endCol && f.endLine === f.startLine ? { endColumn: f.endCol } : {}),
              snippet: { text: f.codeSnippet },
            },
          },
        },
      ],
      partialFingerprints: { primaryLocationLineHash: `${hash}:${occurrence}` },
      properties: { severity: f.severity, aiVerdict: f.aiVerdict, adoption: f.adoption },
      ...(suppression ? { suppressions: [suppression] } : {}),
      ...(f.suggestedCode && f.suggestionStatus === 'VALID' && isOpen(f)
        ? {
            fixes: [
              {
                description: { text: 'VibeSec 추천 수정 코드 (구문 검증 통과)' },
                artifactChanges: [
                  {
                    artifactLocation,
                    replacements: [
                      {
                        deletedRegion: { startLine: f.startLine, endLine: f.endLine },
                        insertedContent: { text: `${f.suggestedCode}\n` },
                      },
                    ],
                  },
                ],
              },
            ],
          }
        : {}),
    };
  });

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'VibeSec',
            semanticVersion: TOOL_VERSION,
            rules: RULES.map((rule) => ({
              id: rule.code,
              name: rule.name,
              shortDescription: { text: rule.name },
              fullDescription: { text: rule.description },
              help: { text: rule.description, markdown: rule.guideMd },
              defaultConfiguration: { level: LEVEL[rule.severity] },
              properties: {
                tags: ['security', `external/cwe/${rule.cwe.toLowerCase()}`, `owasp-top10-2021/${rule.owasp}`],
                precision: 'high',
                'problem.severity': LEVEL[rule.severity],
                'security-severity': SECURITY_SEVERITY[rule.severity],
              },
            })),
          },
        },
        automationDetails: { id: 'vibesec/' },
        invocations: [
          {
            executionSuccessful: true,
            ...(data.scan.startedAt ? { startTimeUtc: data.scan.startedAt.toISOString() } : {}),
            ...(data.scan.finishedAt ? { endTimeUtc: data.scan.finishedAt.toISOString() } : {}),
          },
        ],
        results,
        properties: {
          scanId: data.scan.id,
          scanName: data.scan.name,
          project: data.scan.projectName,
          score: data.scan.score,
          counts: data.scan.counts,
          aiEnabled: data.scan.aiEnabled,
          generatedAt: data.generatedAt.toISOString(),
        },
      },
    ],
  };
}
