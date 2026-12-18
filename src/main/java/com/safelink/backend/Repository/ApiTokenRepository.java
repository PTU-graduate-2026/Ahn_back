package com.safelink.backend.Repository;

import com.safelink.backend.entity.ApiToken;
import org.springframework.data.jpa.repository.JpaRepository;
import java.util.List;
import java.util.Optional;

public interface ApiTokenRepository extends JpaRepository<ApiToken, Long> {
    Optional<ApiToken> findByTokenHash(String tokenHash);
    List<ApiToken> findByMembSeqOrderByCreatedDtDesc(Long membSeq);
    long countByMembSeq(Long membSeq);
}
