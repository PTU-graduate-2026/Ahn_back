-- GitHub 저장소에서 직접 가져와 분석하는 기능(분석 출처 기록) 추가
-- 적용 대상: 로컬 Docker MariaDB, EC2 MariaDB (백엔드 새 버전 배포 전에 먼저 실행)
-- 기존 컬럼과 같이 소문자 snake_case로 만든다 (Hibernate가 엔티티의 대문자 이름을 소문자로 매핑).
-- 운영(ddl-auto=validate)에서는 이 컬럼이 없으면 서버가 시작되지 않는다.

ALTER TABLE sbom_file
    ADD COLUMN source_type     VARCHAR(20)  NOT NULL DEFAULT 'UPLOAD' COMMENT 'UPLOAD 또는 GITHUB',
    ADD COLUMN repo_full_nm    VARCHAR(200) NULL     COMMENT 'GITHUB일 때 owner/repo',
    ADD COLUMN repo_branch     VARCHAR(200) NULL     COMMENT 'GITHUB일 때 분석한 브랜치',
    ADD COLUMN repo_commit_sha VARCHAR(64)  NULL     COMMENT 'GITHUB일 때 분석한 커밋 SHA',
    ADD COLUMN prev_file_seq   BIGINT       NULL     COMMENT '다시 분석으로 만들어졌을 때 직전 분석의 file_seq';
