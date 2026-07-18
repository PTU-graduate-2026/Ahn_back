package com.safelink.backend.Repository;

import com.safelink.backend.entity.SbomFile;
import org.springframework.data.jpa.repository.JpaRepository;
import java.util.List;

public interface SbomFileRepository extends JpaRepository<SbomFile, Long> {
    List<SbomFile> findAllByOrderByUploadDtDesc();
    List<SbomFile> findByMembSeqOrderByUploadDtDesc(Long membSeq);
    List<SbomFile> findByStatus(String status);

}
