/** 의존성 점검에 쓰는 package-lock.json 은 수 MB 가 흔해, 브라우저에서 줄여 보낸다. */
export const MAX_LOCKFILE_BYTES = 15 * 1024 * 1024;

export const isPackageLock = (path: string) =>
  /(^|\/)package-lock\.json$/.test(path);

/**
 * package-lock.json 에서 직접 설치된 패키지(node_modules/<이름>)의 버전만 남긴다.
 * 서버는 package.json 의 직접 의존성 버전만 보므로 나머지(하위 의존성·무결성 해시·URL)는 보내지 않는다.
 * JSON 이 아니면 null (원본을 그대로 보낸다).
 */
export function compactLockfile(text: string): string | null {
  let json: {
    name?: string;
    lockfileVersion?: number;
    packages?: Record<string, { version?: string }>;
    dependencies?: Record<string, { version?: string }>;
  };
  try {
    json = JSON.parse(text);
  } catch {
    return null;
  }
  const packages: Record<string, { version: string }> = {};
  if (json.packages) {
    for (const [key, value] of Object.entries(json.packages)) {
      if (/^node_modules\/(?:@[^/]+\/)?[^/]+$/.test(key) && value?.version) {
        packages[key] = { version: value.version };
      }
    }
  } else if (json.dependencies) {
    // lockfileVersion 1: 최상위 dependencies 가 직접 설치된 패키지
    for (const [name, value] of Object.entries(json.dependencies)) {
      if (value?.version)
        packages[`node_modules/${name}`] = { version: value.version };
    }
  }
  return JSON.stringify(
    { name: json.name, lockfileVersion: json.lockfileVersion, packages },
    null,
    2,
  );
}
