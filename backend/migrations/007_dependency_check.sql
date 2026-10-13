-- 의존성 점검 선택: 켜면 package.json 의 패키지 이름·버전을 OSV.dev(취약점)·npm 레지스트리(존재·생성일)에 조회한다.
-- 코드는 보내지 않는다. 기존 스캔은 의존성 점검 기능이 없던 때라 false 로 둔다.

ALTER TABLE scans ADD COLUMN dependency_check BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE scans ALTER COLUMN dependency_check SET DEFAULT true;
