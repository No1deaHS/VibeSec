import { describe, expect, it } from "vitest";
import { parseSseBuffer } from "./sse";

describe("SSE 파싱", () => {
  it("빈 줄로 끝난 이벤트만 꺼내고, 덜 받은 부분은 다음 조각과 이어 붙이게 남긴다", () => {
    const first = parseSseBuffer(
      'event: status\ndata: {"status":"RUNNING"}\n\nevent: status\ndata: {"sta',
    );
    expect(first.events).toEqual([
      { event: "status", data: '{"status":"RUNNING"}' },
    ]);
    const second = parseSseBuffer(`${first.rest}tus":"COMPLETED"}\n\n`);
    expect(second.events).toEqual([
      { event: "status", data: '{"status":"COMPLETED"}' },
    ]);
    expect(second.rest).toBe("");
  });

  it("하트비트 주석은 무시하고, CRLF·여러 줄 data 도 처리한다", () => {
    const { events } = parseSseBuffer(
      ": ping\r\n\r\nevent: deleted\r\ndata: a\r\ndata: b\r\n\r\n",
    );
    expect(events).toEqual([{ event: "deleted", data: "a\nb" }]);
  });
});
