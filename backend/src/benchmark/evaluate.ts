import { analyzeSource } from '../scanner/analyzer.js';
import { classifyFile } from '../scanner/languages.js';
import { RULES, type RuleCode } from '../scanner/rules.js';
import { BENCHMARK_CASES, type BenchmarkCase } from './cases.js';

export interface RuleScore {
  rule: RuleCode;
  tp: number;
  fn: number;
  fp: number;
  tn: number;
  precision: number | null;
  recall: number | null;
}

export interface BenchmarkReport {
  rules: RuleScore[];
  total: Omit<RuleScore, 'rule'>;
  rulesCovered: number; // 취약 샘플을 1개 이상 탐지한 규칙 수
  misses: string[]; // FN 케이스 id
  falseAlarms: string[]; // FP 케이스 id
}

const ratio = (num: number, den: number): number | null => (den === 0 ? null : num / den);

export function detects(testCase: BenchmarkCase): boolean {
  const { language } = classifyFile(testCase.path);
  if (!language) throw new Error(`지원하지 않는 벤치마크 경로: ${testCase.path}`);
  const result = analyzeSource(testCase.path, testCase.code, language);
  return result.findings.some((f) => f.ruleCode === testCase.rule);
}

/** 규칙별 혼동 행렬: 취약 샘플은 TP/FN, 안전 샘플은 FP/TN 으로 센다. */
export function evaluateBenchmark(cases: readonly BenchmarkCase[] = BENCHMARK_CASES): BenchmarkReport {
  const misses: string[] = [];
  const falseAlarms: string[] = [];
  // 외부 데이터(OSV·npm)로 판정하는 의존성 규칙은 오프라인 벤치마크 대상이 아니다.
  const rules = RULES.filter((rule) => !rule.external).map((rule) => {
    const score: RuleScore = { rule: rule.code, tp: 0, fn: 0, fp: 0, tn: 0, precision: null, recall: null };
    for (const c of cases.filter((x) => x.rule === rule.code)) {
      const hit = detects(c);
      if (c.expected === 'vulnerable') {
        if (hit) score.tp++;
        else {
          score.fn++;
          misses.push(c.id);
        }
      } else if (hit) {
        score.fp++;
        falseAlarms.push(c.id);
      } else score.tn++;
    }
    score.precision = ratio(score.tp, score.tp + score.fp);
    score.recall = ratio(score.tp, score.tp + score.fn);
    return score;
  });
  const sum = (key: 'tp' | 'fn' | 'fp' | 'tn') => rules.reduce((acc, r) => acc + r[key], 0);
  const tp = sum('tp');
  const fn = sum('fn');
  const fp = sum('fp');
  const tn = sum('tn');
  return {
    rules,
    total: { tp, fn, fp, tn, precision: ratio(tp, tp + fp), recall: ratio(tp, tp + fn) },
    rulesCovered: rules.filter((r) => r.tp > 0).length,
    misses,
    falseAlarms,
  };
}
