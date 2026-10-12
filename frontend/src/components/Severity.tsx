"use client";

import { useState } from "react";
import { SEVERITY_LABEL } from "@/lib/format";
import { SEVERITIES, type Severity, type SeverityCounts } from "@/lib/types";

export const SEVERITY_BG: Record<Severity, string> = {
  CRITICAL: "bg-sev-critical",
  HIGH: "bg-sev-high",
  MEDIUM: "bg-sev-medium",
  LOW: "bg-sev-low",
};

const COUNT_KEY: Record<Severity, keyof SeverityCounts> = {
  CRITICAL: "critical",
  HIGH: "high",
  MEDIUM: "medium",
  LOW: "low",
};

/** 색 견본 + 텍스트 라벨 (색만으로 의미를 전달하지 않는다) */
export function SeverityBadge({ severity }: { severity: Severity }) {
  return (
    <span className="inline-flex items-center gap-1.5 whitespace-nowrap text-xs font-medium text-ink">
      <span
        aria-hidden
        className={`inline-block size-2.5 rounded-[3px] ${SEVERITY_BG[severity]}`}
      />
      {SEVERITY_LABEL[severity]}
    </span>
  );
}

/** 심각도 분포: 가로 누적 막대 + 개수 범례 (범례가 표 역할) */
export function SeverityBar({
  counts,
  compact = false,
}: {
  counts: SeverityCounts;
  compact?: boolean;
}) {
  const [hovered, setHovered] = useState<Severity | null>(null);
  const total = SEVERITIES.reduce((sum, s) => sum + counts[COUNT_KEY[s]], 0);
  const segments = SEVERITIES.filter((s) => counts[COUNT_KEY[s]] > 0);

  if (compact) {
    return (
      <span className="inline-flex items-center gap-2 text-xs tabular text-ink-2">
        {SEVERITIES.map((s) => (
          <span
            key={s}
            className="inline-flex items-center gap-1"
            title={`${SEVERITY_LABEL[s]} ${counts[COUNT_KEY[s]]}건`}
          >
            <span
              aria-hidden
              className={`inline-block size-2 rounded-[2px] ${SEVERITY_BG[s]}`}
            />
            {counts[COUNT_KEY[s]]}
          </span>
        ))}
      </span>
    );
  }

  return (
    <figure>
      <figcaption className="sr-only">심각도별 미해결 취약점 분포</figcaption>
      <div className="relative">
        {total === 0 ? (
          <div className="h-4 rounded-[4px] bg-line" />
        ) : (
          <div className="flex h-4 gap-[2px]">
            {segments.map((s, i) => {
              const value = counts[COUNT_KEY[s]];
              // 마우스·키보드 포커스 모두로 툴팁을 띄운다.
              return (
                <button
                  key={s}
                  type="button"
                  aria-label={`${SEVERITY_LABEL[s]} ${value}건`}
                  className={`h-full ${SEVERITY_BG[s]} ${i === 0 ? "rounded-l-[4px]" : ""} ${i === segments.length - 1 ? "rounded-r-[4px]" : ""} ${hovered && hovered !== s ? "opacity-40" : ""}`}
                  style={{ width: `${(value / total) * 100}%`, minWidth: 6 }}
                  onMouseEnter={() => setHovered(s)}
                  onMouseLeave={() => setHovered(null)}
                  onFocus={() => setHovered(s)}
                  onBlur={() => setHovered(null)}
                />
              );
            })}
          </div>
        )}
        {hovered ? (
          <div className="pointer-events-none absolute -top-9 left-0 rounded-md border border-line bg-surface px-2 py-1 text-xs shadow-sm">
            {SEVERITY_LABEL[hovered]} {counts[COUNT_KEY[hovered]]}건 ·{" "}
            {Math.round((counts[COUNT_KEY[hovered]] / total) * 100)}%
          </div>
        ) : null}
      </div>
      <ul className="mt-3 flex flex-wrap gap-x-5 gap-y-1 text-sm">
        {SEVERITIES.map((s) => (
          <li key={s} className="inline-flex items-center gap-1.5 text-ink-2">
            <span
              aria-hidden
              className={`inline-block size-2.5 rounded-[3px] ${SEVERITY_BG[s]}`}
            />
            {SEVERITY_LABEL[s]}{" "}
            <span className="font-semibold tabular text-ink">
              {counts[COUNT_KEY[s]]}
            </span>
          </li>
        ))}
      </ul>
    </figure>
  );
}
