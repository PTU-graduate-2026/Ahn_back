-- 취약점별 CVSS 기본 점수(0.0~10.0) 저장 컬럼 추가
-- 적용 대상: 로컬 Docker MariaDB, EC2 MariaDB (백엔드 새 버전 배포 전에 먼저 실행)
-- 운영(ddl-auto=validate)에서는 이 컬럼이 없으면 서버가 시작되지 않는다.
-- 기존 분석 결과는 NULL로 남는다. 점수를 보려면 다시 분석해야 한다.

ALTER TABLE scan_result
    ADD COLUMN cvss_score DECIMAL(3,1) NULL COMMENT 'CVSS 기본 점수, 점수 없으면 NULL';
