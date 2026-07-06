package com.safelink.backend.entity;

import jakarta.persistence.*;
import lombok.Getter;
import lombok.Setter;
import java.time.LocalDateTime;
// 음 여기가 이제 db랑 직통 연결 1대1 연결하는곳 여기는 이제 실제 테이블 컬럼들이 들어있음
//자바가 sql문을 모르니 java가 디비 테이블을 이해할수 있게끔 하는거고
@Entity // 여기에 어노로 해놔야 서버가 인식함
@Table(name = "memb_mg") // 이건 이제 db 테이블 보면 이름 저런애가 있음
@Getter
@Setter
public class Member {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY) // AI(Auto Increment) 설정
    @Column(name = "MEMB_SEQ")
    private Long membSeq;

    @Column(name = "MEMB_ID", length = 50, unique = true) //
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

    @Column(name = "LGN_FA") // 명세서엔 대문자 L, 소문자 gn이네요!
    private Integer lgnFa = 0;

    @Column(name = "LOCK_DT")
    private LocalDateTime lockDt; // 나중에 10분 잠금 때 쓸 시간입니다.

    @Column(name = "STAT_CD", length = 1)
    private String statCd = "1";

    @Transient
    private String provider;

    @PrePersist
    public void prePersist() {
        if (this.creDt == null) this.creDt = LocalDateTime.now();
        if (this.lgnFa == null) this.lgnFa = 0;
        if (this.statCd == null) this.statCd = "1";
        if (this.salt == null) this.salt = "default_salt";
    }
}