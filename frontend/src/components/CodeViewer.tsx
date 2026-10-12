"use client";

import { useEffect, useMemo, useRef } from "react";
import { SEVERITY_LABEL } from "@/lib/format";
import type { Highlight } from "@/lib/types";
import { SEVERITY_BG } from "./Severity";

interface Props {
  content: string;
  highlights: Highlight[];
  activeId?: number;
  onSelect?: (vulnerabilityId: number) => void;
}

/** 줄 번호 + 취약 구간 강조. 선택한 취약점의 시작 줄로 스크롤한다. */
export function CodeViewer({ content, highlights, activeId, onSelect }: Props) {
  const lines = useMemo(() => content.split(/\r?\n/), [content]);
  const activeRef = useRef<HTMLTableRowElement>(null);
  const active = highlights.find((h) => h.vulnerabilityId === activeId);

  // 줄 번호 → 그 줄을 덮는 취약점들
  const byLine = useMemo(() => {
    const map = new Map<number, Highlight[]>();
    for (const h of highlights) {
      if (h.aiVerdict === "REJECTED" && h.vulnerabilityId !== activeId)
        continue;
      for (let n = h.startLine; n <= h.endLine; n++)
        map.set(n, [...(map.get(n) ?? []), h]);
    }
    return map;
  }, [highlights, activeId]);

  // biome-ignore lint/correctness/useExhaustiveDependencies: 선택한 취약점이 바뀔 때마다 그 줄로 스크롤한다
  useEffect(() => {
    activeRef.current?.scrollIntoView({ block: "center" });
  }, [activeId]);

  return (
    <div className="max-h-[560px] overflow-auto rounded-md border border-line bg-surface">
      <table className="w-full border-collapse font-mono text-[13px] leading-6">
        <tbody>
          {lines.map((line, index) => {
            const number = index + 1;
            const hits = byLine.get(number) ?? [];
            const isActive =
              !!active &&
              number >= active.startLine &&
              number <= active.endLine;
            const starts = hits.filter((h) => h.startLine === number);
            const background = isActive
              ? "var(--hl-active)"
              : hits.length
                ? "var(--hl)"
                : undefined;
            return (
              <tr
                key={number}
                ref={
                  active && number === active.startLine ? activeRef : undefined
                }
                style={{ background }}
              >
                <td className="w-12 select-none border-r border-line px-2 text-right align-top text-muted tabular">
                  {number}
                </td>
                <td className="w-5 select-none align-top">
                  {starts.map((h) => (
                    <button
                      key={h.vulnerabilityId}
                      type="button"
                      title={`${h.ruleCode} · ${SEVERITY_LABEL[h.severity]}`}
                      aria-label={`${h.ruleCode} 취약점으로 이동`}
                      onClick={() => onSelect?.(h.vulnerabilityId)}
                      className={`ml-1 inline-block size-2.5 rounded-[3px] ${SEVERITY_BG[h.severity]}`}
                    />
                  ))}
                </td>
                <td className="whitespace-pre px-2 align-top text-ink">
                  {line || " "}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
