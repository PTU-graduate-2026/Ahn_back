package com.safelink.backend.entity;

import jakarta.persistence.*;
import lombok.Getter;
import lombok.Setter;
import java.time.LocalDateTime;

@Entity
@Table(name = "memb_mg") // 테이블 이름 확인!
@Getter
@Setter
public class Member {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY) // AI(Auto Increment) 설정
    @Column(name = "MEMB_SEQ")
    private Long membSeq;

    @Column(name = "memb_id", length = 50, unique = true) // 디비버에 소문자로 되어있네요!
    private String membId;

    @Column(name = "MEMB_PWD", length = 128, nullable = false)
    private String membPwd;

    @Column(name = "MEMB_NM", length = 50, nullable = false)
    private String membNm;

    @Column(name = "MEMB_EMAIL", length = 100, nullable = false)
    private String membEmail;

    @Column(name = "SALT", length = 128, nullable = false)
    private String salt;

    @Column(name = "CRE_DT") // 디비버엔 대문자!
    private LocalDateTime creDt;

    @Column(name = "Lgn_FA") // 명세서엔 대문자 L, 소문자 gn이네요!
    private Integer lgnFa = 0;

    @Column(name = "LOCK_DT")
    private LocalDateTime lockDt; // 나중에 10분 잠금 때 쓸 시간입니다.

    @Column(name = "STAT_CD", length = 1)
    private String statCd = "1";

    @PrePersist
    public void prePersist() {
        if (this.creDt == null) this.creDt = LocalDateTime.now();
        if (this.lgnFa == null) this.lgnFa = 0;
        if (this.statCd == null) this.statCd = "1";
        if (this.salt == null) this.salt = "default_salt";
    }
}