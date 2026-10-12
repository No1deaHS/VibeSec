import { Fragment, type ReactNode } from "react";

/**
 * 개선 가이드용 최소 Markdown 렌더러.
 * HTML 문자열을 주입(dangerouslySetInnerHTML)하지 않고 React 요소로만 만든다.
 * 지원: ## 제목, - 목록, ``` 코드 블록, `인라인 코드`, **굵게**, 문단
 */
function inline(text: string): ReactNode[] {
  // 조각의 문자 위치(offset)를 key 로 쓴다: 같은 텍스트에서는 항상 같은 값이다.
  let offset = 0;
  return text.split(/(`[^`]+`|\*\*[^*]+\*\*)/g).map((part) => {
    const key = `o${offset}`;
    offset += part.length;
    if (part.startsWith("`") && part.endsWith("`") && part.length > 1) {
      return (
        <code
          key={key}
          className="rounded bg-plane px-1 py-0.5 font-mono text-[0.9em]"
        >
          {part.slice(1, -1)}
        </code>
      );
    }
    if (part.startsWith("**") && part.endsWith("**") && part.length > 3) {
      return <strong key={key}>{part.slice(2, -2)}</strong>;
    }
    return <Fragment key={key}>{part}</Fragment>;
  });
}

export function Markdown({ source }: { source: string }) {
  const blocks: ReactNode[] = [];
  const lines = source.split(/\r?\n/);
  let list: string[] = [];
  let paragraph: string[] = [];

  const flush = () => {
    if (list.length) {
      blocks.push(
        <ul
          key={`ul-${blocks.length}`}
          className="my-3 list-disc space-y-1 pl-5"
        >
          {list.map((item, i) => (
            // biome-ignore lint/suspicious/noArrayIndexKey: 정적 목록
            <li key={i}>{inline(item)}</li>
          ))}
        </ul>,
      );
      list = [];
    }
    if (paragraph.length) {
      blocks.push(
        <p key={`p-${blocks.length}`} className="my-3 leading-7">
          {inline(paragraph.join(" "))}
        </p>,
      );
      paragraph = [];
    }
  };

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i] ?? "";
    if (line.startsWith("```")) {
      flush();
      const code: string[] = [];
      for (i++; i < lines.length && !(lines[i] ?? "").startsWith("```"); i++)
        code.push(lines[i] ?? "");
      blocks.push(
        <pre
          key={`pre-${blocks.length}`}
          className="my-3 overflow-auto rounded-md border border-line bg-plane p-3 font-mono text-[13px] leading-6"
        >
          <code>{code.join("\n")}</code>
        </pre>,
      );
    } else if (line.startsWith("## ")) {
      flush();
      blocks.push(
        <h2
          key={`h-${blocks.length}`}
          className="mt-6 mb-2 text-lg font-semibold"
        >
          {line.slice(3)}
        </h2>,
      );
    } else if (line.startsWith("- ")) {
      if (paragraph.length) flush();
      list.push(line.slice(2));
    } else if (line.trim() === "") {
      flush();
    } else {
      paragraph.push(line.trim());
    }
  }
  flush();
  return <div className="text-sm text-ink">{blocks}</div>;
}
