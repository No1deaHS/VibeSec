-- GitHub App 연동: App 을 설치한 저장소에서 PR 이 열리거나 커밋이 추가되면
-- 바뀐 파일을 스캔하고 결과 요약을 PR 코멘트로 남긴다.

-- Webhook 수신 기록. X-GitHub-Delivery 로 같은 전달을 한 번만 처리한다.
-- payload 에는 워커가 쓰는 필드만 담는다 (원문 전체는 저장하지 않음).
-- run: 처리에 실패(FAILED)한 전달을 GitHub 에서 재전송하면 1 올려 큐 작업 ID 를 새로 만든다.
CREATE TABLE webhook_events (
  delivery_id     VARCHAR(64)  PRIMARY KEY,
  event           VARCHAR(50)  NOT NULL,
  action          VARCHAR(50),
  installation_id BIGINT,
  payload         JSONB        NOT NULL,
  status          VARCHAR(10)  NOT NULL DEFAULT 'QUEUED'
                  CHECK (status IN ('QUEUED', 'PROCESSED', 'IGNORED', 'FAILED')),
  note            VARCHAR(300),
  run             INT          NOT NULL DEFAULT 1,
  scan_id         BIGINT       REFERENCES scans (id) ON DELETE SET NULL,
  received_at     TIMESTAMPTZ  NOT NULL DEFAULT now(),
  processed_at    TIMESTAMPTZ
);
CREATE INDEX webhook_events_status_idx ON webhook_events (status, received_at);

-- VibeSec 사용자에 연결된 App 설치. 설치 하나는 사용자 한 명에게만 연결된다.
-- ai_enabled·dependency_check: 이 설치에서 온 PR 스캔의 AI 검증·의존성 점검 사용 여부 (업로드의 선택과 같은 뜻)
CREATE TABLE github_installations (
  installation_id  BIGINT       PRIMARY KEY,
  user_id          BIGINT       NOT NULL REFERENCES users (id) ON DELETE CASCADE,
  account_login    VARCHAR(100) NOT NULL,
  account_type     VARCHAR(20)  NOT NULL,
  ai_enabled       BOOLEAN      NOT NULL DEFAULT true,
  dependency_check BOOLEAN      NOT NULL DEFAULT true,
  suspended_at     TIMESTAMPTZ,
  linked_at        TIMESTAMPTZ  NOT NULL DEFAULT now()
);
CREATE INDEX github_installations_user_idx ON github_installations (user_id);

-- 설치 연결 요청의 state. 원문 대신 SHA-256 해시만 두고, 한 번 쓰면 지운다.
CREATE TABLE github_link_states (
  state_hash CHAR(64)    PRIMARY KEY,
  user_id    BIGINT      NOT NULL REFERENCES users (id) ON DELETE CASCADE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  expires_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX github_link_states_expires_idx ON github_link_states (expires_at);

-- PR 별 상태: 마지막으로 받은 커밋(늦게 끝난 이전 커밋의 결과가 코멘트를 덮어쓰지 않게)과 우리가 단 코멘트
CREATE TABLE github_pull_requests (
  repo_id          BIGINT       NOT NULL,
  pr_number        INT          NOT NULL,
  repo_full_name   VARCHAR(200) NOT NULL,
  head_sha         VARCHAR(64)  NOT NULL,
  head_received_at TIMESTAMPTZ  NOT NULL,
  comment_id       BIGINT,
  PRIMARY KEY (repo_id, pr_number)
);

-- PR 스캔의 출처: 어느 설치·저장소·PR·커밋을 스캔했는지
CREATE TABLE github_pull_scans (
  scan_id         BIGINT       PRIMARY KEY REFERENCES scans (id) ON DELETE CASCADE,
  installation_id BIGINT       NOT NULL,
  repo_id         BIGINT       NOT NULL,
  repo_full_name  VARCHAR(200) NOT NULL,
  pr_number       INT          NOT NULL,
  pr_url          TEXT         NOT NULL,
  head_sha        VARCHAR(64)  NOT NULL,
  changed_files   INT          NOT NULL,
  truncated       BOOLEAN      NOT NULL DEFAULT false
);
CREATE INDEX github_pull_scans_pr_idx ON github_pull_scans (repo_id, pr_number, head_sha);
