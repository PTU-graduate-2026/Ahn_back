-- 취약점 위험도 추가 정보(CVSS 버전·EPSS·KEV) 저장 컬럼 추가
-- 먼저 sql/2026-10-28_scan_result_cvss_score.sql(cvss_score 컬럼)을 실행한 뒤 이 파일을 실행한다.
-- 적용 대상: 로컬 Docker MariaDB, EC2 MariaDB (백엔드 새 버전 배포 전에 먼저 실행)
-- 운영(ddl-auto=validate)에서는 이 컬럼이 없으면 서버가 시작되지 않고,
-- 로컬(ddl-auto=none)에서도 없으면 분석 결과 저장이 실패한다.
-- 기존 행은 NULL로 남고, 매일 모니터링 재검사 때 원본이 남아 있는 파일부터 채워진다.

ALTER TABLE scan_result
    ADD COLUMN cvss_version VARCHAR(10) NULL COMMENT 'cvss_score의 CVSS 버전 (3.1, 4.0 등)',
    ADD COLUMN epss_score   DOUBLE      NULL COMMENT 'EPSS: 30일 안에 악용될 확률(0~1)',
    ADD COLUMN kev_yn       VARCHAR(1)  NULL COMMENT 'CISA KEV(실제 악용 중) 등록 여부 Y/N';
