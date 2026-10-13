import { unzip } from "fflate";

/**
 * zip 업로드는 브라우저에서 풀어 기존 업로드와 같은 { path, content } 목록으로 보낸다.
 * 서버는 신뢰할 수 없는 압축 파일을 직접 풀지 않으므로 압축 폭탄이 서버 자원을 쓰지 못한다.
 * 브라우저에서도 항목 수·풀어서 읽을 총량을 제한해 탭이 멈추지 않게 한다.
 */
export const ZIP_LIMITS = {
  /** zip 파일 자체 크기 */
  maxZipBytes: 20 * 1024 * 1024,
  /** 항목 수 (폴더 포함) — 작은 항목 수십만 개로 만든 폭탄 차단 */
  maxEntries: 10_000,
  /** 실제로 풀어서 읽을 총량 — 서버 업로드 한도(5MB)보다 넉넉히 */
  maxExtractBytes: 30 * 1024 * 1024,
};

export class ZipError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ZipError";
  }
}

export interface ArchiveEntry {
  path: string;
  size: number;
  text: () => Promise<string>;
}

export interface ZipReadResult {
  entries: ArchiveEntry[];
  /** 고르지 않은 항목 (미지원 형식·크기 초과·바이너리 등) */
  skipped: number;
  /** ../·절대 경로 같은 위험한 경로 (zip slip) */
  unsafe: string[];
}

/**
 * zip 안 경로를 업로드 경로로 정규화한다. 폴더 항목은 null,
 * ../·절대 경로·드라이브 경로·제어 문자가 있으면 zip slip 시도로 보고 null.
 */
export function safeZipPath(name: string): string | null {
  const path = name.replace(/\\/g, "/").replace(/^(\.\/)+/, "");
  if (!path || path.endsWith("/")) return null;
  if (
    path.startsWith("/") ||
    /^[a-zA-Z]:/.test(path) ||
    path.split("/").some((segment) => segment === ".." || segment === "") ||
    // biome-ignore lint/suspicious/noControlCharactersInRegex: 제어 문자 경로 거부가 목적
    /[\u0000-\u001f]/.test(path)
  ) {
    return null;
  }
  return path;
}

const isMacMetadata = (name: string) =>
  name.startsWith("__MACOSX/") || /(^|\/)\._/.test(name);
const isDirectory = (name: string) => /[\\/]$/.test(name);

/**
 * zip 을 풀어 accept(path, size) 가 고른 항목만 돌려준다.
 * 고르지 않은 항목은 압축을 풀지 않으므로(fflate filter) 큰 파일이 있어도 메모리를 쓰지 않는다.
 */
export function readZip(
  data: Uint8Array,
  accept: (path: string, size: number) => boolean,
): Promise<ZipReadResult> {
  return new Promise((resolve, reject) => {
    let count = 0;
    let total = 0;
    let skipped = 0;
    const unsafe: string[] = [];
    let failure: ZipError | null = null;

    unzip(
      data,
      {
        filter(file) {
          if (failure) return false;
          if (++count > ZIP_LIMITS.maxEntries) {
            failure = new ZipError(
              `zip 안의 항목이 너무 많습니다 (최대 ${ZIP_LIMITS.maxEntries.toLocaleString()}개)`,
            );
            return false;
          }
          if (isDirectory(file.name) || isMacMetadata(file.name)) return false;
          const path = safeZipPath(file.name);
          if (path === null) {
            unsafe.push(file.name);
            return false;
          }
          if (!accept(path, file.originalSize)) {
            skipped++;
            return false;
          }
          total += file.originalSize;
          if (total > ZIP_LIMITS.maxExtractBytes) {
            failure = new ZipError(
              "압축을 풀면 너무 큽니다. 점검할 폴더만 따로 압축해 올려 주세요",
            );
            return false;
          }
          return true;
        },
      },
      (error, files) => {
        if (failure) return reject(failure);
        if (error) return reject(new ZipError("zip 파일을 읽을 수 없습니다"));
        const decoder = new TextDecoder();
        const entries: ArchiveEntry[] = [];
        for (const [name, bytes] of Object.entries(files)) {
          const path = safeZipPath(name);
          // 바이너리(NUL 포함)는 분석할 수 없으므로 제외
          if (!path || bytes.includes(0)) {
            skipped++;
            continue;
          }
          entries.push({
            path,
            size: bytes.length,
            text: async () => decoder.decode(bytes),
          });
        }
        resolve({ entries, skipped, unsafe });
      },
    );
  });
}
