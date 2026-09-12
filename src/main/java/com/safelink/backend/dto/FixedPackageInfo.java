package com.safelink.backend.dto;

import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.Setter;

// PR 응답/본문에 함께 내려주는, "실제로 이번에 고친 패키지" 요약 한 줄.
@Getter
@Setter
@AllArgsConstructor
public class FixedPackageInfo {
    private String pkgName;
    private String pkgType;
    private String currentVersion;
    private String targetVersion;
    private String severity;
    private String vulnId;
    private boolean viaOverride; // true면 전이 의존성이라 overrides로 강제 고정한 경우
}
