-- 2차 범위: Refresh Token (교체·재사용 감지)
-- 토큰 원문은 저장하지 않고 SHA-256 해시만 둔다. 같은 로그인에서 이어진 토큰은 family_id 로 묶어,
-- 이미 교체된 토큰이 다시 쓰이면(탈취 의심) 묶음 전체를 폐기한다.

CREATE TABLE refresh_tokens (
  id          BIGSERIAL PRIMARY KEY,
  user_id     BIGINT      NOT NULL REFERENCES users (id) ON DELETE CASCADE,
  family_id   UUID        NOT NULL,
  token_hash  CHAR(64)    NOT NULL UNIQUE,
  expires_at  TIMESTAMPTZ NOT NULL,
  used_at     TIMESTAMPTZ,
  revoked_at  TIMESTAMPTZ,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX refresh_tokens_family_idx ON refresh_tokens (family_id);
CREATE INDEX refresh_tokens_expires_idx ON refresh_tokens (expires_at);
