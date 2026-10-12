/**
 * 업로드 파일 분류: AST 분석(JS/TS) / 시크릿 패턴만 검사(text) / 제외(skip)
 */
export type Language = 'javascript' | 'typescript' | 'text';

const JS_EXT = new Set(['.js', '.jsx', '.mjs', '.cjs']);
const TS_EXT = new Set(['.ts', '.tsx', '.mts', '.cts']);
const TEXT_EXT = new Set([
  '.json',
  '.yml',
  '.yaml',
  '.py',
  '.rb',
  '.go',
  '.java',
  '.kt',
  '.php',
  '.properties',
  '.toml',
  '.ini',
  '.cfg',
  '.conf',
  '.sh',
  '.tf',
  '.xml',
  '.gradle',
]);
const SKIP_DIRS = ['node_modules/', 'dist/', 'build/', '.next/', 'vendor/', '.git/', 'coverage/'];
const LOCK_FILES = new Set(['package-lock.json', 'yarn.lock', 'pnpm-lock.yaml', 'bun.lock', 'composer.lock']);

export interface FileClass {
  language: Language | null;
  skipReason: string | null;
}

function extname(fileName: string): string {
  const dot = fileName.lastIndexOf('.');
  return dot <= 0 ? '' : fileName.slice(dot).toLowerCase();
}

export function classifyFile(path: string): FileClass {
  const normalized = `/${path}`;
  if (SKIP_DIRS.some((dir) => normalized.includes(`/${dir}`))) {
    return { language: null, skipReason: '의존성·빌드 산출물 디렉터리' };
  }
  const fileName = path.slice(path.lastIndexOf('/') + 1);
  if (LOCK_FILES.has(fileName)) return { language: null, skipReason: '잠금 파일' };
  if (/\.min\.(js|css)$/i.test(fileName)) return { language: null, skipReason: '압축(minified) 파일' };
  if (fileName === '.env' || fileName.startsWith('.env.')) return { language: 'text', skipReason: null };

  const ext = extname(fileName);
  if (JS_EXT.has(ext)) return { language: 'javascript', skipReason: null };
  if (TS_EXT.has(ext)) return { language: 'typescript', skipReason: null };
  if (TEXT_EXT.has(ext)) return { language: 'text', skipReason: null };
  return { language: null, skipReason: '지원하지 않는 파일 형식' };
}

export const isAstLanguage = (language: Language): boolean => language === 'javascript' || language === 'typescript';

/** JSX 구문을 켤지: .ts 에 JSX 를 켜면 `<T>expr` 형 변환을 파싱하지 못한다. */
export function usesJsx(path: string): boolean {
  const ext = extname(path.slice(path.lastIndexOf('/') + 1));
  return ext !== '.ts' && ext !== '.mts' && ext !== '.cts';
}
