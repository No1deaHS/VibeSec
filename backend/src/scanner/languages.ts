/**
 * 업로드 파일 분류: AST 분석(JS/TS, HTML 안의 <script>) / 시크릿 패턴만 검사(text) / 제외(skip)
 */
export type Language = 'javascript' | 'typescript' | 'html' | 'text';

const JS_EXT = new Set(['.js', '.jsx', '.mjs', '.cjs']);
const TS_EXT = new Set(['.ts', '.tsx', '.mts', '.cts']);
/** HTML 과 서버 템플릿 (<script>·이벤트 속성 분석 + 템플릿별 원문 출력 <%- %>·{{{ }}}·!{}·| safe 검사) */
const HTML_EXT = new Set(['.html', '.htm', '.ejs', '.hbs', '.handlebars', '.pug', '.jade', '.njk', '.nunjucks']);

/** 업로드 1개 파일 최대 크기. 넘으면 분석하지 않는다 (번들·외부 라이브러리가 대부분). */
export const MAX_FILE_BYTES = 512 * 1024;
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
  '.sql', // Supabase 마이그레이션 (RLS)
  '.rules', // firestore.rules·storage.rules
]);
const SKIP_DIRS = ['node_modules/', 'dist/', 'build/', '.next/', 'vendor/', '.git/', 'coverage/'];
// package-lock.json 은 의존성 점검에서 설치 버전을 읽으려고 받는다 (브라우저가 버전만 남겨 줄여 보낸다).
const LOCK_FILES = new Set(['yarn.lock', 'pnpm-lock.yaml', 'bun.lock', 'composer.lock']);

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
  if (HTML_EXT.has(ext)) return { language: 'html', skipReason: null };
  if (TEXT_EXT.has(ext)) return { language: 'text', skipReason: null };
  return { language: null, skipReason: '지원하지 않는 파일 형식' };
}

export const isAstLanguage = (language: Language): boolean => language === 'javascript' || language === 'typescript';

const TEST_PATH =
  /(^|\/)(?:tests?|__tests__|__mocks__|spec|cypress|e2e|fixtures?)\/|\.(?:spec|test|e2e)\.[cm]?[jt]sx?$/i;

const LOCALE_PATH = /(^|\/)(?:i18n|l10n|locales?|langs?|translations?)\//i;

/**
 * 이름 기반 시크릿(password = '…')을 건너뛸 파일: 예시 계정이 많은 테스트 코드와,
 * "비밀번호"·"토큰" 같은 화면 문구가 값인 번역 파일. 실제 키 형식(토큰·PEM 등)은 계속 탐지한다.
 */
export const skipsNamedSecrets = (path: string): boolean => TEST_PATH.test(path) || LOCALE_PATH.test(path);

/**
 * JSX 구문을 켤지: .ts 에 JSX 를 켜면 `<T>expr` 형 변환을 파싱하지 못하고,
 * HTML 안의 <script> 는 일반 JS 라 JSX 가 필요 없다.
 */
export function usesJsx(path: string): boolean {
  const ext = extname(path.slice(path.lastIndexOf('/') + 1));
  return !['.ts', '.mts', '.cts'].includes(ext) && !HTML_EXT.has(ext);
}
