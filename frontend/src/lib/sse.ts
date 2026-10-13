import { ApiError } from "./api";

/**
 * SSE(text/event-stream) 를 fetch 로 읽는다.
 * 브라우저 EventSource 는 Authorization 헤더를 붙일 수 없어서, 응답 본문 스트림을 직접 이벤트로 나눈다.
 */
export interface SseEvent {
  event: string;
  data: string;
}

/** 버퍼에서 완성된 이벤트(빈 줄로 끝나는 블록)를 꺼내고, 덜 받은 나머지는 rest 로 돌려준다. */
export function parseSseBuffer(buffer: string): {
  events: SseEvent[];
  rest: string;
} {
  const normalized = buffer.replace(/\r\n?/g, "\n");
  const blocks = normalized.split("\n\n");
  const rest = blocks.pop() ?? "";
  const events: SseEvent[] = [];
  for (const block of blocks) {
    let event = "message";
    const data: string[] = [];
    for (const line of block.split("\n")) {
      if (!line || line.startsWith(":")) continue; // 주석(하트비트)
      const colon = line.indexOf(":");
      const field = colon === -1 ? line : line.slice(0, colon);
      const value = colon === -1 ? "" : line.slice(colon + 1).replace(/^ /, "");
      if (field === "event") event = value;
      else if (field === "data") data.push(value);
    }
    if (data.length) events.push({ event, data: data.join("\n") });
  }
  return { events, rest };
}

/** 스트림이 서버에서 닫힐 때까지 이벤트를 onEvent 로 넘긴다. 오류 응답이면 ApiError. */
export async function streamSse(
  path: string,
  token: string | null,
  onEvent: (event: SseEvent) => void,
  signal: AbortSignal,
): Promise<void> {
  const headers: Record<string, string> = { accept: "text/event-stream" };
  if (token) headers.authorization = `Bearer ${token}`;
  const response = await fetch(`/api/v1${path}`, {
    headers,
    signal,
    cache: "no-store",
  });
  if (!response.ok || !response.body) {
    const body = (await response.json().catch(() => null)) as {
      error?: { code: string; message: string };
    } | null;
    throw new ApiError(
      response.status,
      body?.error?.code ?? "INTERNAL_ERROR",
      body?.error?.message ?? `구독에 실패했습니다 (${response.status})`,
    );
  }
  const reader = response.body.pipeThrough(new TextDecoderStream()).getReader();
  let buffer = "";
  for (;;) {
    const { value, done } = await reader.read();
    if (done) break;
    const parsed = parseSseBuffer(buffer + value);
    buffer = parsed.rest;
    for (const event of parsed.events) onEvent(event);
  }
}
