-- AI 판정 재사용: 같은 입력(규칙·언어·탐지 메시지·취약 코드·주변 문맥·프롬프트 버전)의 SHA-256.
-- 같은 스캔 안의 중복 후보는 AI 를 한 번만 부르고, 같은 사용자의 다음 스캔에서는 이전 판정을 다시 쓴다.
-- 코드 원문이 아니라 해시만 저장하며, 재사용은 같은 사용자의 스캔 사이에서만 한다.

ALTER TABLE vulnerabilities ADD COLUMN ai_input_hash TEXT; -- 64자 16진수
CREATE INDEX vulnerabilities_ai_input_hash_idx ON vulnerabilities (ai_input_hash) WHERE ai_input_hash IS NOT NULL;
