package com.safelink.backend.entity;

import jakarta.persistence.*;
import lombok.Getter;
import lombok.Setter;
import java.time.LocalDateTime;

/**
 * CI(GitHub Actions 등)에서 로그인 세션 없이 호출할 때 쓰는 API 토큰.
 * 원문 토큰은 발급 응답에서 한 번만 보여주고, DB에는 SHA-256 해시만 저장한다.
 */
@Entity
@Table(name = "api_token")
@Getter
@Setter
public class ApiToken {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    @Column(name = "TOKEN_SEQ")
    private Long tokenSeq;

    @Column(name = "MEMB_SEQ", nullable = false)
    private Long membSeq;

    @Column(name = "TOKEN_NM", nullable = false)
    private String tokenNm;

    @Column(name = "TOKEN_HASH", nullable = false, unique = true, length = 64)
    private String tokenHash;

    // 목록에서 어떤 토큰인지 알아볼 수 있게 앞 몇 글자만 남긴다.
    @Column(name = "TOKEN_PREFIX", nullable = false, length = 16)
    private String tokenPrefix;

    @Column(name = "CREATED_DT")
    private LocalDateTime createdDt;

    @Column(name = "LAST_USED_DT")
    private LocalDateTime lastUsedDt;

    @PrePersist
    public void prePersist() {
        if (this.createdDt == null) this.createdDt = LocalDateTime.now();
    }
}
