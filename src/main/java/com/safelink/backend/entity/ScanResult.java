package com.safelink.backend.entity;

import jakarta.persistence.*;
import lombok.Getter;
import lombok.Setter;
import java.math.BigDecimal;
import java.time.LocalDateTime;

@Entity
@Table(name = "scan_result")
@Getter
@Setter
public class ScanResult {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    @Column(name = "RESULT_SEQ")
    private Long resultSeq;

    @Column(name = "FILE_SEQ")
    private Long fileSeq;

    @Column(name = "VULN_ID")
    private String vulnId;

    @Column(name = "CVE_ID")
    private String cveId;

    @Column(name = "SOURCE")
    private String source;

    @Column(name = "PKG_NAME")
    private String pkgName;

    @Column(name = "PKG_TYPE")
    private String pkgType;

    @Column(name = "PKG_VERSION")
    private String pkgVersion;

    @Column(name = "SEVERITY")
    private String severity;

    @Column(name = "FIXED_VER")
    private String fixedVer;

    // CVSS 기본 점수(0.0~10.0). 점수를 못 구한 취약점이나 이 컬럼이 생기기 전 결과는 null.
    @Column(name = "CVSS_SCORE", precision = 3, scale = 1)
    private BigDecimal cvssScore;

    @Column(name = "SCAN_DT")
    private LocalDateTime scanDt;

    @PrePersist
    public void prePersist() {
        if (this.scanDt == null) this.scanDt = LocalDateTime.now();
    }
}
