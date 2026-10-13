"use client";

import { formatDate, scoreGrade } from "@/lib/format";

/** 점수 변화를 기호와 글자로 (색만으로 전달하지 않는다) */
export function ScoreDelta({
  latest,
  previous,
}: {
  latest: number | null;
  previous: number | null;
}) {
  if (latest === null || previous === null) return null;
  const diff = latest - previous;
  if (diff === 0) return <span className="text-xs text-ink-2">변화 없음</span>;
  return (
    <span
      className={`text-xs font-medium tabular ${diff > 0 ? "text-good" : "text-sev-high"}`}
    >
      {diff > 0 ? `▲ ${diff}` : `▼ ${-diff}`}
      <span className="sr-only">
        {diff > 0 ? " 점 올랐습니다" : " 점 내렸습니다"}
      </span>
    </span>
  );
}

/** 목록용 미니 추이선 */
export function Sparkline({ scores }: { scores: number[] }) {
  if (scores.length < 2) return null;
  const width = 96;
  const height = 28;
  const step = width / (scores.length - 1);
  const points = scores
    .map(
      (score, i) =>
        `${(i * step).toFixed(1)},${(height - (score / 100) * height).toFixed(1)}`,
    )
    .join(" ");
  return (
    <svg
      viewBox={`0 0 ${width} ${height}`}
      width={width}
      height={height}
      role="img"
      aria-label={`최근 점수 ${scores.join(", ")}`}
      className="overflow-visible"
    >
      <polyline
        points={points}
        fill="none"
        stroke="var(--accent)"
        strokeWidth="2"
        strokeLinejoin="round"
        strokeLinecap="round"
      />
    </svg>
  );
}

const GRADE_LINES = [90, 70, 40];

/** 스캔별 보안 점수 추이 (0~100, 등급 기준선 포함) */
export function ScoreChart({
  points,
}: {
  points: Array<{
    scanId: number;
    name: string;
    score: number;
    finishedAt: string;
  }>;
}) {
  const width = 640;
  const height = 220;
  const pad = { top: 12, right: 16, bottom: 28, left: 36 };
  const plotW = width - pad.left - pad.right;
  const plotH = height - pad.top - pad.bottom;
  const x = (i: number) =>
    pad.left +
    (points.length === 1 ? plotW / 2 : (i / (points.length - 1)) * plotW);
  const y = (score: number) => pad.top + plotH - (score / 100) * plotH;
  const path = points
    .map(
      (p, i) =>
        `${i === 0 ? "M" : "L"}${x(i).toFixed(1)},${y(p.score).toFixed(1)}`,
    )
    .join(" ");
  const first = points[0];
  const last = points.at(-1);

  return (
    <figure>
      <svg
        viewBox={`0 0 ${width} ${height}`}
        className="h-auto w-full"
        role="img"
        aria-label={
          first && last
            ? `보안 점수 추이: 스캔 ${points.length}회, ${first.score}점에서 ${last.score}점`
            : "보안 점수 추이"
        }
      >
        {[0, ...GRADE_LINES, 100].map((score) => (
          <g key={score}>
            <line
              x1={pad.left}
              x2={width - pad.right}
              y1={y(score)}
              y2={y(score)}
              stroke="var(--line)"
              strokeDasharray={GRADE_LINES.includes(score) ? "4 4" : undefined}
            />
            <text
              x={pad.left - 8}
              y={y(score) + 4}
              textAnchor="end"
              fontSize="11"
              fill="var(--muted)"
            >
              {score}
            </text>
          </g>
        ))}
        <path
          d={path}
          fill="none"
          stroke="var(--accent)"
          strokeWidth="2.5"
          strokeLinejoin="round"
        />
        {points.map((p, i) => (
          <circle
            key={p.scanId}
            cx={x(i)}
            cy={y(p.score)}
            r="4"
            fill="var(--accent)"
          >
            <title>{`${p.name} · ${p.score}점 (${scoreGrade(p.score)}) · ${formatDate(p.finishedAt)}`}</title>
          </circle>
        ))}
        {first ? (
          <text
            x={x(0)}
            y={height - 8}
            fontSize="11"
            fill="var(--muted)"
            textAnchor={points.length === 1 ? "middle" : "start"}
          >
            {formatDate(first.finishedAt)}
          </text>
        ) : null}
        {last && points.length > 1 ? (
          <text
            x={x(points.length - 1)}
            y={height - 8}
            fontSize="11"
            fill="var(--muted)"
            textAnchor="end"
          >
            {formatDate(last.finishedAt)}
          </text>
        ) : null}
      </svg>
      <figcaption className="mt-1 text-xs text-muted">
        점선은 등급 기준 (90 양호 · 70 주의 · 40 위험). 점에 마우스를 올리면
        스캔 정보가 보입니다.
      </figcaption>
    </figure>
  );
}
