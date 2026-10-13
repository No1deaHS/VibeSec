/**
 * 탐지 정확도 측정: npm run benchmark
 * 기준(성과 지표): 탐지 규칙 10종 이상, 전체 Recall·Precision 80% 이상. 미달이면 종료 코드 1 (CI 실패).
 */
import { evaluateBenchmark } from '../src/benchmark/evaluate.js';

const MIN_RULES = 10;
const MIN_RATE = 0.8;

const pct = (value: number | null) => (value === null ? '   -  ' : `${(value * 100).toFixed(1).padStart(5)}%`);

const report = evaluateBenchmark();

console.log('규칙              TP  FN  FP  TN  Precision  Recall');
console.log('----------------  --  --  --  --  ---------  ------');
for (const r of report.rules) {
  console.log(
    `${r.rule.padEnd(16)}  ${String(r.tp).padStart(2)}  ${String(r.fn).padStart(2)}  ${String(r.fp).padStart(2)}  ${String(r.tn).padStart(2)}    ${pct(r.precision)}  ${pct(r.recall)}`,
  );
}
const t = report.total;
console.log('----------------  --  --  --  --  ---------  ------');
console.log(
  `${'전체'.padEnd(14)}  ${String(t.tp).padStart(3)} ${String(t.fn).padStart(3)} ${String(t.fp).padStart(3)} ${String(t.tn).padStart(3)}    ${pct(t.precision)}  ${pct(t.recall)}`,
);
console.log(`\n탐지 규칙 수: ${report.rulesCovered}종`);
if (report.misses.length) console.log(`미탐(FN): ${report.misses.join(', ')}`);
if (report.falseAlarms.length) console.log(`오탐(FP): ${report.falseAlarms.join(', ')}`);

const passed = report.rulesCovered >= MIN_RULES && (t.precision ?? 0) >= MIN_RATE && (t.recall ?? 0) >= MIN_RATE;
console.log(passed ? '\n✅ 성과 기준 통과' : '\n❌ 성과 기준 미달 (10종 이상, Precision·Recall 80% 이상)');
process.exitCode = passed ? 0 : 1;
