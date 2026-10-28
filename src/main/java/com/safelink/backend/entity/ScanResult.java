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

    // ── 위험도 점수 (2026-10-28) ──
    // CVSS 기본 점수(0.0~10.0). 점수를 못 구한 취약점이나 이 컬럼이 생기기 전 결과는 null.
    // (sql/2026-10-28_scan_result_cvss_score.sql)
    @Column(name = "CVSS_SCORE", precision = 3, scale = 1)
    private BigDecimal cvssScore;

    // 아래 3개: sql/2026-10-28_scan_result_epss_kev.sql
    // 예전 분석 기록은 NULL → 매일 모니터링 재검사 때 원본이 남아 있으면 채워진다.

    // 위 CVSS 점수의 버전 (예: "3.1", "4.0")
    @Column(name = "CVSS_VERSION")
    private String cvssVersion;

    // EPSS: 앞으로 30일 안에 실제로 악용될 확률 (0~1)
    @Column(name = "EPSS_SCORE")
    private Double epssScore;

    // KEV: 미국 CISA가 "실제 악용 중"으로 등록한 취약점이면 Y, 아니면 N
    @Column(name = "KEV_YN")
    private String kevYn;

    @Column(name = "SCAN_DT")
    private LocalDateTime scanDt;

    @PrePersist
    public void prePersist() {
        if (this.scanDt == null) this.scanDt = LocalDateTime.now();
    }
}
