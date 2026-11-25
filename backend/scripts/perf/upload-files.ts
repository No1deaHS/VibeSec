/**
 * 업로드 측정용 파일 목록: 벤치마크 사례(취약·안전 코드 276건)를 차례로 쓰고,
 * JS/TS 파일에는 안전한 보조 함수를 붙여 실제 소스 파일 크기(약 3KB)에 가깝게 만든다.
 * 같은 개수를 주면 항상 같은 파일 목록이 나온다.
 */
import { BENCHMARK_CASES } from '../../src/benchmark/cases.js';

const JS_LIKE = /\.(?:[cm]?jsx?|tsx?)$/;
const FILLER_FUNCTIONS = 7;

/** 탐지 대상이 없는 평범한 함수들 (이름이 겹치지 않게 파일 번호를 붙인다) */
function filler(fileIndex: number): string {
  let code = '';
  for (let k = 0; k < FILLER_FUNCTIONS; k++) {
    code += `
function perfHelper${fileIndex}_${k}(items, limit) {
  const result = [];
  for (const item of items) {
    if (!item || typeof item.value !== 'number') continue;
    const score = Math.round(item.value * ${k + 2} * 100) / 100;
    result.push({ id: String(item.id), score, label: item.label ? item.label.trim() : 'item-' + item.id });
  }
  result.sort((a, b) => b.score - a.score || a.id.localeCompare(b.id));
  return result.slice(0, limit ?? ${10 + k});
}
`;
  }
  return code;
}

export function buildUploadFiles(count: number): Array<{ path: string; content: string }> {
  return Array.from({ length: count }, (_, i) => {
    // 7 은 사례 수(276)와 서로소라 276개까지 겹치지 않고 규칙이 골고루 섞인다.
    const sample = BENCHMARK_CASES[(i * 7) % BENCHMARK_CASES.length];
    if (!sample) throw new Error('벤치마크 사례가 없습니다');
    const content = JS_LIKE.test(sample.path) ? `${sample.code}\n${filler(i)}` : sample.code;
    return { path: `pkg-${String(i + 1).padStart(3, '0')}/${sample.path}`, content };
  });
}
