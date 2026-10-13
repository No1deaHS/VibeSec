-- 2차 범위: 추천 재생성·버전 관리
-- 추천 코드는 버전마다 남기고, vulnerabilities 의 suggested_code·suggestion_status·suggestion_error 는
-- "지금 보여 주는 버전(suggestion_version)" 의 값을 그대로 담는다. (기존 조회·지표 쿼리는 바꾸지 않아도 된다)

CREATE TABLE suggestions (
  id               BIGSERIAL PRIMARY KEY,
  vulnerability_id BIGINT       NOT NULL REFERENCES vulnerabilities (id) ON DELETE CASCADE,
  version          INT          NOT NULL CHECK (version >= 1),
  status           VARCHAR(8)   NOT NULL
                   CHECK (status IN ('PENDING', 'VALID', 'INVALID', 'NONE', 'FAILED')),
  code             TEXT,
  explanation      TEXT,
  error            TEXT,
  model            VARCHAR(50),
  hint             VARCHAR(200),
  created_at       TIMESTAMPTZ  NOT NULL DEFAULT now(),
  finished_at      TIMESTAMPTZ,
  UNIQUE (vulnerability_id, version)
);

ALTER TABLE vulnerabilities
  ADD COLUMN suggestion_version INT,
  ADD COLUMN adopted_version    INT;

-- 스캔 때 AI 가 만든 추천을 1번 버전으로 옮긴다.
INSERT INTO suggestions (vulnerability_id, version, status, code, explanation, error, model, created_at, finished_at)
SELECT id, 1, suggestion_status, suggested_code, ai_explanation, suggestion_error, ai_model, created_at, created_at
  FROM vulnerabilities
 WHERE ai_verdict <> 'UNVERIFIED';

UPDATE vulnerabilities SET suggestion_version = 1 WHERE ai_verdict <> 'UNVERIFIED';
UPDATE vulnerabilities SET adopted_version = suggestion_version WHERE adoption IS NOT NULL;
