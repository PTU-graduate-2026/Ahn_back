package com.safelink.backend.Repository;

import com.safelink.backend.entity.ScanResult;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.Collection;
import java.util.List;

public interface ScanResultRepository extends JpaRepository<ScanResult, Long> {
    List<ScanResult> findByFileSeq(Long fileSeq);
    // 파일 여러 개를 한 번에 조회 (대시보드·목록의 N+1 제거용)
    List<ScanResult> findByFileSeqIn(Collection<Long> fileSeqs);

    // 회원 탈퇴 시 그 회원 파일들의 취약점 결과를 한 번에 삭제
    @Modifying
    @Query("delete from ScanResult r where r.fileSeq in :fileSeqs")
    int deleteByFileSeqIn(@Param("fileSeqs") Collection<Long> fileSeqs);
}
