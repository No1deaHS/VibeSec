import { ApiError } from "./api";

/**
 * Content-Disposition 에서 파일 이름을 꺼낸다. 한글 이름이 담기는 filename*(RFC 5987)을 먼저 보고,
 * 없거나 깨졌으면 filename 을 쓴다. 경로 구분자는 _ 로 바꾼다.
 */
export function filenameFromDisposition(header: string | null): string | null {
  if (!header) return null;
  const clean = (name: string) => name.trim().replace(/[\\/]/g, "_") || null;
  const extended = /filename\*\s*=\s*UTF-8''([^;]+)/i.exec(header)?.[1];
  if (extended) {
    try {
      return clean(decodeURIComponent(extended));
    } catch {
      // 잘못된 퍼센트 인코딩 → filename 으로 대체
    }
  }
  const plain =
    /filename\s*=\s*"([^"]*)"/i.exec(header)?.[1] ??
    /filename\s*=\s*([^;]+)/i.exec(header)?.[1];
  return plain ? clean(plain) : null;
}

/** 첨부 파일 응답(보고서 등)을 받는다. 오류 응답이면 ApiError. */
export async function apiDownload(
  path: string,
  token: string | null,
): Promise<{ blob: Blob; filename: string | null }> {
  let response: Response;
  try {
    response = await fetch(`/api/v1${path}`, {
      headers: token ? { authorization: `Bearer ${token}` } : {},
      cache: "no-store",
    });
  } catch {
    throw new ApiError(
      0,
      "NETWORK_ERROR",
      "서버에 연결할 수 없습니다. 잠시 후 다시 시도하세요.",
    );
  }
  if (!response.ok) {
    const body = (await response.json().catch(() => null)) as {
      error?: { code: string; message: string };
    } | null;
    throw new ApiError(
      response.status,
      body?.error?.code ?? "INTERNAL_ERROR",
      body?.error?.message ?? `다운로드에 실패했습니다 (${response.status})`,
    );
  }
  return {
    blob: await response.blob(),
    filename: filenameFromDisposition(
      response.headers.get("content-disposition"),
    ),
  };
}

/** 받은 파일을 브라우저 다운로드로 저장한다 (새 창에서 열지 않는다). */
export function saveBlob(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  document.body.append(link);
  link.click();
  link.remove();
  // 클릭 직후 바로 해제하면 일부 브라우저에서 다운로드가 취소된다.
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
