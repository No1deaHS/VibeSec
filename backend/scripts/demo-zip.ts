/**
 * 시연용 샘플 프로젝트를 업로드용 zip 으로 만든다: npm run demo:zip
 *   demo/sample-shop/ → demo/sample-shop.zip (커밋하지 않음, 루트 .gitignore)
 * 발표자용 README.md 는 넣지 않는다. 압축만 하고 샘플 코드는 실행하지 않는다.
 * 같은 입력이면 같은 zip 이 나오도록 파일 순서·날짜를 고정한다.
 */
import { readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { join, relative, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { crc32, deflateRawSync } from 'node:zlib';

const REPO_ROOT = fileURLToPath(new URL('../..', import.meta.url));
const SOURCE = join(REPO_ROOT, 'demo', 'sample-shop');
const OUTPUT = join(REPO_ROOT, 'demo', 'sample-shop.zip');
/** zip 에 넣지 않는 것: 발표자용 안내, 설치·빌드 산출물 */
const EXCLUDE = new Set(['README.md', 'node_modules', '.next']);

/** 2026-01-01 00:00 (DOS 날짜·시간 형식) */
const DOS_DATE = ((2026 - 1980) << 9) | (1 << 5) | 1;
const DOS_TIME = 0;
const UTF8_NAMES = 0x0800;
const DEFLATE = 8;

function listFiles(dir: string, out: string[] = []): string[] {
  for (const name of readdirSync(dir).sort()) {
    if (EXCLUDE.has(name)) continue;
    const path = join(dir, name);
    if (statSync(path).isDirectory()) listFiles(path, out);
    else out.push(path);
  }
  return out;
}

/** 최소한의 zip 작성기: 항목마다 deflate 압축 + 중앙 디렉터리 (UTF-8 이름) */
export function buildZip(entries: Array<{ name: string; data: Buffer }>): Buffer {
  const parts: Buffer[] = [];
  const central: Buffer[] = [];
  let offset = 0;
  for (const { name, data } of entries) {
    const nameBytes = Buffer.from(name, 'utf8');
    const compressed = deflateRawSync(data);
    const crc = crc32(data);

    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0); // 로컬 파일 헤더
    local.writeUInt16LE(20, 4); // 풀 때 필요한 버전 2.0
    local.writeUInt16LE(UTF8_NAMES, 6);
    local.writeUInt16LE(DEFLATE, 8);
    local.writeUInt16LE(DOS_TIME, 10);
    local.writeUInt16LE(DOS_DATE, 12);
    local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(compressed.length, 18);
    local.writeUInt32LE(data.length, 22);
    local.writeUInt16LE(nameBytes.length, 26);
    local.writeUInt16LE(0, 28); // 추가 필드 없음
    parts.push(local, nameBytes, compressed);

    const header = Buffer.alloc(46);
    header.writeUInt32LE(0x02014b50, 0); // 중앙 디렉터리 헤더
    header.writeUInt16LE(20, 4); // 만든 버전
    header.writeUInt16LE(20, 6); // 풀 때 필요한 버전
    header.writeUInt16LE(UTF8_NAMES, 8);
    header.writeUInt16LE(DEFLATE, 10);
    header.writeUInt16LE(DOS_TIME, 12);
    header.writeUInt16LE(DOS_DATE, 14);
    header.writeUInt32LE(crc, 16);
    header.writeUInt32LE(compressed.length, 20);
    header.writeUInt32LE(data.length, 24);
    header.writeUInt16LE(nameBytes.length, 28);
    // 30~41: 추가 필드·주석 길이, 디스크 번호, 내부·외부 속성 = 0
    header.writeUInt32LE(offset, 42); // 로컬 헤더 위치
    central.push(header, nameBytes);

    offset += local.length + nameBytes.length + compressed.length;
  }
  const centralSize = central.reduce((sum, b) => sum + b.length, 0);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0); // 중앙 디렉터리 끝
  end.writeUInt16LE(entries.length, 8);
  end.writeUInt16LE(entries.length, 10);
  end.writeUInt32LE(centralSize, 12);
  end.writeUInt32LE(offset, 16);
  return Buffer.concat([...parts, ...central, end]);
}

const entries = listFiles(SOURCE).map((path) => ({
  name: relative(SOURCE, path).split(sep).join('/'),
  data: readFileSync(path),
}));
const zip = buildZip(entries);
writeFileSync(OUTPUT, zip);
console.log(`demo/sample-shop.zip 을 만들었습니다: 파일 ${entries.length}개, ${(zip.length / 1024).toFixed(1)} KB`);
for (const { name } of entries) console.log(`  ${name}`);
