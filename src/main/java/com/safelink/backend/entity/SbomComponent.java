package com.safelink.backend.entity;

import jakarta.persistence.*;
import lombok.Getter;
import lombok.Setter;

@Entity
@Table(name = "sbom_component")
@Getter
@Setter
public class SbomComponent {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    @Column(name = "COMPONENT_SEQ")
    private Long componentSeq;

    @Column(name = "FILE_SEQ")
    private Long fileSeq;

    @Column(name = "PKG_NAME")
    private String pkgName;

    @Column(name = "PKG_VERSION")
    private String pkgVersion;

    @Column(name = "PKG_TYPE")
    private String pkgType;

    @Column(name = "LICENSE")
    private String license;
}