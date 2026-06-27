package com.safelink.backend.Repository;

import com.safelink.backend.entity.SbomComponent;
import org.springframework.data.jpa.repository.JpaRepository;
import java.util.List;

public interface SbomComponentRepository extends JpaRepository<SbomComponent, Long> {
    List<SbomComponent> findByFileSeq(Long fileSeq);
}