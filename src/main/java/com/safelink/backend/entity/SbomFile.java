package com.safelink.backend.entity;

import jakarta.persistence.*;
import lombok.Getter;
import lombok.Setter;
import java.time.LocalDateTime;

@Entity
@Table(name = "sbom_file")
@Getter
@Setter
public class SbomFile {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    @Column(name = "FILE_SEQ")
    private Long fileSeq;

    @Column(name = "MEMB_SEQ")
    private Long membSeq;

    @Column(name = "FILE_NM")
    private String fileNm;

    @Column(name = "FILE_PATH")
    private String filePath;

    @Column(name = "FILE_SIZE")
    private Long fileSize;

    @Column(name = "UPLOAD_DT")
    private LocalDateTime uploadDt;

    @Column(name = "STATUS")
    private String status = "1";

    // 분석 대상을 어디서 가져왔는지: "UPLOAD"(파일 직접 업로드) / "GITHUB"(저장소에서 가져옴).
    // 기존 행은 컬럼 기본값(UPLOAD)으로 채워진다 - sql/2026-10-16_sbom_file_github_source.sql 참고.
    @Column(name = "SOURCE_TYPE")
    private String sourceType = "UPLOAD";

    // 아래 3개는 sourceType=GITHUB일 때만 값이 있다.
    // PR은 이 저장소/브랜치로만 만들 수 있고, 분석 이후 새 커밋이 생겼는지는 commitSha로 판단한다.
    @Column(name = "REPO_FULL_NM")
    private String repoFullName;

    @Column(name = "REPO_BRANCH")
    private String repoBranch;

    @Column(name = "REPO_COMMIT_SHA")
    private String repoCommitSha;

    // "다시 분석"으로 만들어진 기록이면 직전 분석의 파일 번호 (수정 전/후 비교용)
    @Column(name = "PREV_FILE_SEQ")
    private Long prevFileSeq;

    @PrePersist
    public void prePersist() {
        if (this.uploadDt == null) this.uploadDt = LocalDateTime.now();
        if (this.status == null) this.status = "1";
        if (this.sourceType == null) this.sourceType = "UPLOAD";
    }
}