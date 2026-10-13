-- 2차 범위: 프로젝트 단위 추이 대시보드
-- 같은 코드베이스를 여러 번 스캔한 결과를 프로젝트로 묶어 점수·취약점 변화를 본다.

CREATE TABLE projects (
  id         BIGSERIAL PRIMARY KEY,
  user_id    BIGINT       NOT NULL REFERENCES users (id) ON DELETE CASCADE,
  name       VARCHAR(100) NOT NULL,
  created_at TIMESTAMPTZ  NOT NULL DEFAULT now()
);
-- 사용자마다 이름(대소문자 무시)이 같은 프로젝트는 하나뿐
CREATE UNIQUE INDEX projects_user_name_uq ON projects (user_id, lower(name));

ALTER TABLE scans ADD COLUMN project_id BIGINT REFERENCES projects (id) ON DELETE SET NULL;
CREATE INDEX scans_project_finished_idx ON scans (project_id, finished_at);

-- 기존 스캔은 스캔 이름이 같으면 같은 프로젝트로 묶는다 (기본 이름 "이름 없는 스캔"은 제외)
INSERT INTO projects (user_id, name, created_at)
SELECT DISTINCT ON (user_id, lower(name)) user_id, name, queued_at
  FROM scans
 WHERE name <> '이름 없는 스캔'
 ORDER BY user_id, lower(name), queued_at;

UPDATE scans s
   SET project_id = p.id
  FROM projects p
 WHERE p.user_id = s.user_id AND lower(p.name) = lower(s.name);
