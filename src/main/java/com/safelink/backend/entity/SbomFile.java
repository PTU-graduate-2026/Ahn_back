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

    @PrePersist
    public void prePersist() {
        if (this.uploadDt == null) this.uploadDt = LocalDateTime.now();
        if (this.status == null) this.status = "1";
    }
}