"use client";

import { useEffect, useRef, useState } from "react";
import { copyToClipboard } from "@/lib/clipboard";

/** 예제 코드 블록 + 복사 버튼. 클립보드가 막히면 코드를 선택해 두어 직접 복사하게 한다. */
export function CopyCode({ code }: { code: string }) {
  const pre = useRef<HTMLPreElement>(null);
  const timer = useRef<ReturnType<typeof setTimeout> | undefined>(undefined);
  const [label, setLabel] = useState("복사");

  useEffect(() => () => clearTimeout(timer.current), []);

  async function onCopy() {
    clearTimeout(timer.current);
    if (await copyToClipboard(code)) {
      setLabel("복사됨");
      timer.current = setTimeout(() => setLabel("복사"), 1800);
      return;
    }
    setLabel("직접 선택해 복사");
    const selection = window.getSelection();
    if (pre.current && selection) {
      const range = document.createRange();
      range.selectNodeContents(pre.current);
      selection.removeAllRanges();
      selection.addRange(range);
    }
  }

  return (
    <div className="relative overflow-hidden rounded-lg border border-line bg-surface">
      <button
        type="button"
        onClick={onCopy}
        aria-live="polite"
        className="absolute top-2 right-2 rounded-md border border-line bg-plane px-2.5 py-1 text-xs font-medium text-ink-2 hover:text-ink focus-visible:outline-2 focus-visible:outline-accent"
      >
        {label}
      </button>
      <pre
        ref={pre}
        className="overflow-x-auto p-4 pt-10 font-mono text-[13px] leading-6 text-ink"
      >
        <code>{code}</code>
      </pre>
    </div>
  );
}
