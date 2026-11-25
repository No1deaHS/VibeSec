/**
 * 스캔 입력 만들기: 업로드(POST /scans)와 GitHub PR 스캔이 같은 규칙으로 파일을 고르고 스캔을 만든다.
 */
import type { Queryable } from '../db/pool.js';
import { classifyFile, type Language, MAX_FILE_BYTES } from '../scanner/languages.js';

export interface ScanFileInput {
  path: string;
  language: Language | 'unknown';
  /** 분석할 원문 (건너뛴 파일은 null) */
  content: string | null;
  status: 'PENDING' | 'SKIPPED';
  skipReason: string | null;
}

/** 업로드 경로 정규화: 상대 경로만 허용하고 ..·드라이브 문자·제어 문자는 거부한다. */
export function normalizeUploadPath(raw: string): string | null {
  const path = raw
    .replace(/\\/g, '/')
    .replace(/^(?:\.\/)+/, '')
    .replace(/^\/+/, '');
  if (!path || path.length > 500) return null;
  // biome-ignore lint/suspicious/noControlCharactersInRegex: 제어 문자 거부가 목적
  if (/[\u0000-\u001f\u007f]/.test(path) || /^[a-zA-Z]:/.test(path)) return null;
  if (path.split('/').some((segment) => segment === '' || segment === '.' || segment === '..')) return null;
  return path;
}

export const FILE_TOO_LARGE = '파일이 너무 큽니다 (최대 512KB)';
export const BINARY_FILE = '바이너리 파일';

export const skippedFile = (path: string, language: Language | 'unknown', reason: string | null): ScanFileInput => ({
  path,
  language,
  content: null,
  status: 'SKIPPED',
  skipReason: reason,
});

/** 분석 대상 판정: 지원 형식 → 크기(512KB) → 바이너리 순으로 보고, 해당하면 이유와 함께 건너뛴다. */
export function toScanFile(path: string, content: string): ScanFileInput {
  const { language, skipReason } = classifyFile(path);
  if (!language) return skippedFile(path, 'unknown', skipReason);
  if (Buffer.byteLength(content, 'utf8') > MAX_FILE_BYTES) return skippedFile(path, language, FILE_TOO_LARGE);
  if (content.includes('\u0000')) return skippedFile(path, language, BINARY_FILE);
  return { path, language, content, status: 'PENDING', skipReason: null };
}

export interface NewScan {
  userId: number;
  name: string;
  /** 같은 이름(대소문자 무시)의 프로젝트에 묶는다. 없으면 새로 만든다. */
  projectName: string | null;
  aiEnabled: boolean;
  dependencyCheck: boolean;
  files: ScanFileInput[];
}

/** 프로젝트 + 스캔 + 파일 행을 만든다. 호출한 쪽의 트랜잭션 안에서 부른다. */
export async function insertScan(client: Queryable, scan: NewScan): Promise<number> {
  const project = scan.projectName
    ? await client.query<{ id: number }>(
        `INSERT INTO projects (user_id, name) VALUES ($1, $2)
         ON CONFLICT (user_id, (lower(name))) DO UPDATE SET name = projects.name
         RETURNING id`,
        [scan.userId, scan.projectName],
      )
    : null;
  const { rows } = await client.query<{ id: number }>(
    `INSERT INTO scans (user_id, name, file_count, project_id, ai_enabled, dependency_check)
     VALUES ($1, $2, $3, $4, $5, $6) RETURNING id`,
    [scan.userId, scan.name, scan.files.length, project?.rows[0]?.id ?? null, scan.aiEnabled, scan.dependencyCheck],
  );
  const id = rows[0]?.id;
  if (!id) throw new Error('스캔 생성 실패');
  await client.query(
    `INSERT INTO scan_files (scan_id, path, language, content, status, skip_reason)
     SELECT $1, * FROM unnest($2::text[], $3::text[], $4::text[], $5::text[], $6::text[])`,
    [
      id,
      scan.files.map((f) => f.path),
      scan.files.map((f) => f.language),
      scan.files.map((f) => f.content),
      scan.files.map((f) => f.status),
      scan.files.map((f) => f.skipReason),
    ],
  );
  return id;
}
