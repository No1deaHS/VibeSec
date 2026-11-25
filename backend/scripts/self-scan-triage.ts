/**
 * 자체 스캔(npm run self-scan) 판정 기록: VibeSec 자신의 코드에서 나온 탐지 중 오탐과 그 사유.
 * 다음이 모두 맞아야 같은 탐지로 본다 (줄 번호는 코드가 바뀌면 밀리므로 쓰지 않는다).
 * - 규칙·파일
 * - 감싸는 함수(scope): 이름 있는 가장 안쪽 함수, 라우트 등록 콜백이면 "GET /경로", 함수 밖이면 "(파일 최상위)"
 * - 탐지 구간(시작~끝 줄)에 code 조각이 들어 있음: 그 쿼리에만 있는 고유한 부분을 적는다
 * 기록 하나가 탐지 여러 건에 맞으면 어느 것도 오탐으로 처리하지 않는다.
 * 같은 파일·같은 함수에 같은 모양의 새 쿼리가 생겨도 자동으로 오탐 처리되지 않게 하기 위해서다.
 * 실제 문제는 코드를 고쳐 탐지되지 않게 하므로 여기에는 남기지 않는다.
 */
export interface SelfTriage {
  rule: string;
  path: string;
  /** 감싸는 함수 또는 라우트 (자체 스캔 출력의 "위치" 그대로) */
  scope: string;
  /** 탐지 구간에만 있는 고유한 코드 조각 */
  code: string;
  reason: string;
}

/** 취약점 목록 필터: WHERE 절은 고정 조각과 bind() 가 돌려주는 $n 자리표시자로만 만들고 값은 모두 바인딩 파라미터로 넘긴다 */
const BOUND_FILTER_SQL =
  'WHERE 절을 고정 SQL 조각과 $n 자리표시자로만 조립하고 심각도·OWASP·경로·상태·페이지 값은 모두 바인딩 파라미터로 넘긴다 (경로 접두어는 escapeLike + ESCAPE, 쿼리 스키마가 패턴·열거형으로 값 제한). SQL 문 자체는 사용자가 바꿀 수 없다';

export const SELF_TRIAGE: SelfTriage[] = [
  {
    rule: 'VS-SQLI',
    path: 'backend/src/routes/scans.ts',
    scope: 'GET /scans/:scanId/vulnerabilities',
    code: 'ORDER BY CASE v.severity',
    reason: BOUND_FILTER_SQL,
  },
  {
    rule: 'VS-SQLI',
    path: 'backend/src/routes/scans.ts',
    scope: 'GET /scans/:scanId/vulnerabilities',
    code: 'SELECT COUNT(*)::int AS total',
    reason: BOUND_FILTER_SQL,
  },
];
