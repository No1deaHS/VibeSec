-- VibeSec MVP 스키마 (4개 테이블)
-- users → scans → scan_files → vulnerabilities
-- 탐지 규칙(rules)은 코드 상수 카탈로그(src/scanner/rules.ts)로 관리한다.

CREATE TABLE users (
  id            BIGSERIAL PRIMARY KEY,
  email         VARCHAR(255) NOT NULL,
  password_hash TEXT         NOT NULL,
  created_at    TIMESTAMPTZ  NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX users_email_lower_uq ON users (lower(email));

-- 스캔 = 비동기 작업 단위
CREATE TABLE scans (
  id             BIGSERIAL PRIMARY KEY,
  user_id        BIGINT       NOT NULL REFERENCES users (id) ON DELETE CASCADE,
  name           VARCHAR(100) NOT NULL,
  status         VARCHAR(10)  NOT NULL DEFAULT 'QUEUED'
                 CHECK (status IN ('QUEUED', 'RUNNING', 'COMPLETED', 'FAILED')),
  stage          VARCHAR(10)  CHECK (stage IN ('AST', 'AI', 'SCORE')),
  error_message  TEXT,
  file_count     INT          NOT NULL DEFAULT 0,
  critical_count INT          NOT NULL DEFAULT 0,
  high_count     INT          NOT NULL DEFAULT 0,
  medium_count   INT          NOT NULL DEFAULT 0,
  low_count      INT          NOT NULL DEFAULT 0,
  score          SMALLINT     CHECK (score BETWEEN 0 AND 100),
  queued_at      TIMESTAMPTZ  NOT NULL DEFAULT now(),
  started_at     TIMESTAMPTZ,
  finished_at    TIMESTAMPTZ
);
CREATE INDEX scans_user_queued_idx ON scans (user_id, queued_at DESC);
CREATE INDEX scans_status_idx ON scans (status);

-- 업로드 파일: 워커 입력 + 하이라이팅 원문 (content 는 보관 기간 후 NULL)
CREATE TABLE scan_files (
  id          BIGSERIAL PRIMARY KEY,
  scan_id     BIGINT       NOT NULL REFERENCES scans (id) ON DELETE CASCADE,
  path        VARCHAR(500) NOT NULL,
  language    VARCHAR(20)  NOT NULL,
  content     TEXT,
  status      VARCHAR(10)  NOT NULL DEFAULT 'PENDING'
              CHECK (status IN ('PENDING', 'ANALYZED', 'SKIPPED', 'FAILED')),
  skip_reason VARCHAR(200),
  UNIQUE (scan_id, path)
);

-- 탐지 결과 + AI 판정 + 리팩토링 추천 + 사용자 피드백(오탐 신고·채택)
CREATE TABLE vulnerabilities (
  id                BIGSERIAL PRIMARY KEY,
  scan_id           BIGINT      NOT NULL REFERENCES scans (id) ON DELETE CASCADE,
  scan_file_id      BIGINT      NOT NULL REFERENCES scan_files (id) ON DELETE CASCADE,
  rule_code         VARCHAR(30) NOT NULL,
  severity          VARCHAR(8)  NOT NULL CHECK (severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')),
  start_line        INT         NOT NULL,
  end_line          INT         NOT NULL,
  start_col         INT,
  end_col           INT,
  code_snippet      TEXT        NOT NULL,
  message           TEXT        NOT NULL,
  ai_verdict        VARCHAR(12) NOT NULL DEFAULT 'UNVERIFIED'
                    CHECK (ai_verdict IN ('CONFIRMED', 'REJECTED', 'UNVERIFIED')),
  ai_explanation    TEXT,
  ai_model          VARCHAR(50),
  suggested_code    TEXT,
  suggestion_status VARCHAR(8)  NOT NULL DEFAULT 'NONE'
                    CHECK (suggestion_status IN ('VALID', 'INVALID', 'NONE')),
  suggestion_error  TEXT,
  status            VARCHAR(16) NOT NULL DEFAULT 'OPEN' CHECK (status IN ('OPEN', 'FALSE_POSITIVE')),
  adoption          VARCHAR(10) CHECK (adoption IN ('ACCEPTED', 'REJECTED')),
  feedback_at       TIMESTAMPTZ,
  created_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX vulnerabilities_scan_severity_idx ON vulnerabilities (scan_id, severity);
CREATE INDEX vulnerabilities_file_idx ON vulnerabilities (scan_file_id);
