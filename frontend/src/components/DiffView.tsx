"use client";

import { diffLines } from "diff";
import { useMemo } from "react";

type Cell = { text: string; kind: "same" | "del" | "add" } | null;

function splitLines(value: string): string[] {
  const lines = value.split(/\r?\n/);
  if (lines.length > 1 && lines[lines.length - 1] === "") lines.pop();
  return lines;
}

/** 원본(왼쪽) ↔ 추천 코드(오른쪽) 나란히 보기. 삭제는 −, 추가는 + 기호로도 표시한다. */
function buildRows(original: string, suggested: string): Array<[Cell, Cell]> {
  const rows: Array<[Cell, Cell]> = [];
  const changes = diffLines(`${original}\n`, `${suggested}\n`);
  for (let i = 0; i < changes.length; i++) {
    const change = changes[i];
    if (!change) continue;
    const lines = splitLines(change.value);
    if (!change.added && !change.removed) {
      for (const text of lines)
        rows.push([
          { text, kind: "same" },
          { text, kind: "same" },
        ]);
      continue;
    }
    if (change.removed) {
      const next = changes[i + 1];
      const added = next?.added ? splitLines(next.value) : [];
      if (next?.added) i++;
      const height = Math.max(lines.length, added.length);
      for (let k = 0; k < height; k++) {
        const left = lines[k];
        const right = added[k];
        rows.push([
          left === undefined ? null : { text: left, kind: "del" },
          right === undefined ? null : { text: right, kind: "add" },
        ]);
      }
      continue;
    }
    for (const text of lines) rows.push([null, { text, kind: "add" }]);
  }
  return rows;
}

const MARK = { same: " ", del: "−", add: "+" } as const;
const BG = {
  same: undefined,
  del: "var(--diff-del)",
  add: "var(--diff-add)",
} as const;

function DiffCell({ cell }: { cell: Cell }) {
  if (!cell) return <td className="w-1/2 bg-plane" colSpan={2} />;
  return (
    <>
      <td
        className="w-5 select-none px-1 text-center align-top text-ink-2"
        style={{ background: BG[cell.kind] }}
      >
        {MARK[cell.kind]}
      </td>
      <td
        className="whitespace-pre-wrap break-all px-2 align-top text-ink"
        style={{ background: BG[cell.kind] }}
      >
        {cell.text || " "}
      </td>
    </>
  );
}

export function DiffView({
  original,
  suggested,
}: {
  original: string;
  suggested: string;
}) {
  const rows = useMemo(
    () => buildRows(original, suggested),
    [original, suggested],
  );
  return (
    <div className="overflow-auto rounded-md border border-line bg-surface">
      <table className="w-full table-fixed border-collapse font-mono text-[13px] leading-6">
        <thead>
          <tr className="border-b border-line text-left font-sans text-xs text-ink-2">
            <th colSpan={2} className="px-2 py-1.5 font-medium">
              원본 코드
            </th>
            <th
              colSpan={2}
              className="border-l border-line px-2 py-1.5 font-medium"
            >
              추천 코드
            </th>
          </tr>
        </thead>
        <tbody>
          {rows.map(([left, right], index) => (
            // biome-ignore lint/suspicious/noArrayIndexKey: diff 행은 순서 자체가 정체성
            <tr key={index}>
              <DiffCell cell={left} />
              <DiffCell cell={right} />
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
