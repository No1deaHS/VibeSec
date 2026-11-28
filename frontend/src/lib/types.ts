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
  /** SSE 로만 오는 AI 검증 진행 (끝난 수 / 전체) */
  progress?: { done: number; total: number } | null;
  /** 묶인 프로젝트 (추이 대시보드) */
  project?: { id: number; name: string } | null;
  /** AI 검증 사용 여부 (false 면 코드가 외부 AI 로 전송되지 않은 스캔) */
  aiEnabled: boolean;
  /** 의존성 점검(OSV·npm 레지스트리 조회) 사용 여부 */
  dependencyCheck: boolean;
  /** GitHub PR 에서 온 스캔의 PR 번호·저장소·주소 (업로드 스캔은 null) */
  pullRequest?: { number: number; repository: string; url: string } | null;
}

/** VibeSec 계정에 연결한 GitHub App 설치 */
export interface GithubInstallation {
  installationId: number;
  account: { login: string; type: string };
  /** 이 설치의 PR 스캔에 AI 검증 사용 */
  aiAnalysis: boolean;
  /** 이 설치의 PR 스캔에 의존성 점검 사용 */
  dependencyCheck: boolean;
  suspended: boolean;
  linkedAt: string;
  /** GitHub 에서 저장소 선택을 바꾸거나 App 을 제거하는 화면 */
  manageUrl: string;
  repositories?: {
    total: number;
    items: { fullName: string; private: boolean; url: string }[];
  } | null;
  repositoryError?: string | null;
}

export interface GithubStatus {
  /** 서버에 GitHub App 이 설정되어 있는지 */
  enabled: boolean;
  appUrl: string | null;
  installations: GithubInstallation[];
}

export interface ProjectSummary {
  id: number;
  name: string;
  createdAt: string;
  scanCount: number;
  lastScannedAt: string | null;
  latestScore: number | null;
  previousScore: number | null;
  /** 최근 완료 스캔 점수 (오래된 순) */
  recentScores: number[];
}

export interface ProjectDetail extends ProjectSummary {
  trend: Array<{
    scanId: number;
    name: string;
    score: number;
    counts: SeverityCounts;
    finishedAt: string;
  }>;
  ruleChanges: Array<{
    ruleCode: string;
    ruleName: string;
    latest: number;
    previous: number;
  }>;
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
  /** 지금 보여 주는 추천 버전 / 채택 여부를 기록한 버전 */
  suggestionVersion: number | null;
  adoptedVersion: number | null;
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

/** 추천 버전 상태: 만드는 중(PENDING)·생성 실패(FAILED) 포함 */
export type SuggestionVersionStatus = SuggestionStatus | "PENDING" | "FAILED";

/** 추천 코드 한 버전 (1번은 스캔 때 만든 추천, 2번부터 다시 만든 추천) */
export interface Suggestion {
  version: number;
  status: SuggestionVersionStatus;
  code: string | null;
  explanation: string | null;
  error: string | null;
  model: string | null;
  hint: string | null;
  current: boolean;
  adopted: boolean;
  createdAt: string;
  finishedAt: string | null;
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
