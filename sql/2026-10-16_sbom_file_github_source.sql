-- GitHub 저장소에서 직접 가져와 분석하는 기능(분석 출처 기록) 추가
-- 적용 대상: 로컬 Docker MariaDB, EC2 MariaDB (백엔드 새 버전 배포 전에 먼저 실행)
-- 운영(ddl-auto=validate)에서는 이 컬럼이 없으면 서버가 시작되지 않는다.

ALTER TABLE sbom_file
    ADD COLUMN SOURCE_TYPE     VARCHAR(20)  NOT NULL DEFAULT 'UPLOAD' COMMENT 'UPLOAD 또는 GITHUB',
    ADD COLUMN REPO_FULL_NM    VARCHAR(200) NULL     COMMENT 'GITHUB일 때 owner/repo',
    ADD COLUMN REPO_BRANCH     VARCHAR(200) NULL     COMMENT 'GITHUB일 때 분석한 브랜치',
    ADD COLUMN REPO_COMMIT_SHA VARCHAR(64)  NULL     COMMENT 'GITHUB일 때 분석한 커밋 SHA',
    ADD COLUMN PREV_FILE_SEQ   BIGINT       NULL     COMMENT '다시 분석으로 만들어졌을 때 직전 분석의 FILE_SEQ';
