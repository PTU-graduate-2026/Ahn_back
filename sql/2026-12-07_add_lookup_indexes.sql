-- 조회 컬럼 인덱스 추가
-- 배경: scan_result.file_seq, sbom_component.file_seq, sbom_file.memb_seq에 인덱스가 없어
--       파일 하나를 조회할 때마다 테이블 전체를 훑었다. (EXPLAIN type=ALL)
CREATE INDEX IF NOT EXISTS idx_scan_result_file_seq    ON scan_result (file_seq);
CREATE INDEX IF NOT EXISTS idx_sbom_component_file_seq ON sbom_component (file_seq);
CREATE INDEX IF NOT EXISTS idx_sbom_file_memb_upload   ON sbom_file (memb_seq, upload_dt);
