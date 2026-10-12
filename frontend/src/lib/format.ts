import type { AiVerdict, ScanStage, ScanStatus, Severity } from "./types";

export const SEVERITY_LABEL: Record<Severity, string> = {
  CRITICAL: "치명",
  HIGH: "높음",
  MEDIUM: "보통",
  LOW: "낮음",
};

export const STATUS_LABEL: Record<ScanStatus, string> = {
  QUEUED: "대기 중",
  RUNNING: "분석 중",
  COMPLETED: "완료",
  FAILED: "실패",
};

export const STAGES: { key: ScanStage; label: string }[] = [
  { key: "AST", label: "정적 분석(AST)" },
  { key: "AI", label: "AI 검증" },
  { key: "SCORE", label: "점수 계산" },
];

export const VERDICT_LABEL: Record<AiVerdict, string> = {
  CONFIRMED: "AI 확인",
  REJECTED: "AI 오탐 판정",
  UNVERIFIED: "AI 미검증",
};

const dateTime = new Intl.DateTimeFormat("ko-KR", {
  dateStyle: "medium",
  timeStyle: "short",
});

export const formatDate = (iso: string | null) =>
  iso ? dateTime.format(new Date(iso)) : "-";

export const percent = (value: number | null, digits = 0) =>
  value === null ? "-" : `${(value * 100).toFixed(digits)}%`;

export function duration(ms: number | null): string {
  if (ms === null) return "-";
  if (ms < 1000) return `${ms}ms`;
  return `${(ms / 1000).toFixed(1)}초`;
}

/** 점수 구간 설명 (색 없이 텍스트로 전달) */
export function scoreGrade(score: number | null): string {
  if (score === null) return "";
  if (score >= 90) return "양호";
  if (score >= 70) return "주의";
  if (score >= 40) return "위험";
  return "심각";
}
