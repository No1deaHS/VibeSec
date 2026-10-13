-- AI 검증 선택: 끄면 코드가 외부 AI(Anthropic API)로 전송되지 않고 AST 결과만 저장한다.
-- 기존 스캔은 AI 검증을 쓰던 방식 그대로 true.

ALTER TABLE scans ADD COLUMN ai_enabled BOOLEAN NOT NULL DEFAULT true;
