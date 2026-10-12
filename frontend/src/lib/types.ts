// 백엔드 API 응답 타입 (backend/src/routes 의 스키마와 일치)

export type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
export const SEVERITIES: Severity[] = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];

export type ScanStatus = "QUEUED" | "RUNNING" | "COMPLETED" | "FAILED";
export type ScanStage = "AST" | "AI" | "SCORE";
export type AiVerdict = "CONFIRMED" | "REJECTED" | "UNVERIFIED";
export type SuggestionStatus = "VALID" | "INVALID" | "NONE";
export type VulnerabilityStatus = "OPEN" | "FALSE_POSITIVE";
export type Adoption = "ACCEPTED" | "REJECTED" | null;

export interface PageMeta {
  page: number;
  size: number;
  total: number;
}

export interface SeverityCounts {
  critical: number;
  high: number;
  medium: number;
  low: number;
}

export interface Scan {
  id: number;
  name: string;
  status: ScanStatus;
  stage: ScanStage | null;
  score: number | null;
  fileCount: number;
  counts: SeverityCounts;
  errorMessage: string | null;
  queuedAt: string;
  startedAt: string | null;
  finishedAt: string | null;
}

export interface ScanFile {
  id: number;
  path: string;
  language: string;
  status: "PENDING" | "ANALYZED" | "SKIPPED" | "FAILED";
  skipReason: string | null;
  contentAvailable: boolean;
  vulnerabilityCount: number;
}

export interface Highlight {
  vulnerabilityId: number;
  ruleCode: string;
  severity: Severity;
  aiVerdict: AiVerdict;
  startLine: number;
  endLine: number;
  startCol: number | null;
  endCol: number | null;
}

export interface FileContent {
  id: number;
  path: string;
  language: string;
  content: string;
  highlights: Highlight[];
}

export interface VulnerabilityItem {
  id: number;
  scanId: number;
  fileId: number;
  filePath: string;
  ruleCode: string;
  ruleName: string;
  owasp: string;
  cwe: string;
  severity: Severity;
  startLine: number;
  endLine: number;
  startCol: number | null;
  endCol: number | null;
  message: string;
  aiVerdict: AiVerdict;
  suggestionStatus: SuggestionStatus;
  status: VulnerabilityStatus;
  adoption: Adoption;
}

export interface VulnerabilityDetail extends VulnerabilityItem {
  language: string;
  codeSnippet: string;
  aiExplanation: string | null;
  aiModel: string | null;
  suggestedCode: string | null;
  suggestionError: string | null;
  feedbackAt: string | null;
  createdAt: string;
  rule: {
    code: string;
    name: string;
    owasp: string;
    owaspName: string;
    cwe: string;
    description: string;
  };
}

export interface Rule {
  code: string;
  name: string;
  owasp: string;
  owaspName: string;
  cwe: string;
  severity: Severity;
  languages: string[];
  description: string;
}

export interface RuleDetail extends Rule {
  guideMd: string;
}

export interface Metrics {
  detection: {
    precision: number | null;
    recall: number | null;
    rulesCovered: number;
    cases: number;
  };
  adoption: {
    eligible: number;
    accepted: number;
    rejected: number;
    pending: number;
    rate: number | null;
  };
  falsePositive: { reported: number; total: number; rate: number | null };
  scans: {
    total: number;
    completed: number;
    failed: number;
    completionRate: number | null;
    avgDurationMs: number | null;
  };
}

export interface TokenResponse {
  accessToken: string;
  tokenType: "Bearer";
  expiresIn: number;
}
