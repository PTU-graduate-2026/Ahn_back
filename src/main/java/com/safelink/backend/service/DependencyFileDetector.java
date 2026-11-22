package com.safelink.backend.service;

import java.util.Locale;
import java.util.Map;
import java.util.Set;

// 업로드된 단일 파일이 "의존성 파일"(lock 파일, pom.xml, .jar 등)인지 판별한다.
// 의존성 파일은 SBOM이 아니라서 바로 Grype에 넣을 수 없고, 임시 폴더에 넣어 Syft로 SBOM을 만들어야 한다.
//
// Syft는 파일 "이름"을 보고 어떤 파서를 쓸지 정하기 때문에(예: package-lock.json),
// 임시 폴더에 넣을 때는 반드시 canonicalName()이 돌려준 정확한 이름을 써야 한다.
//
// 목록은 Syft 1.54.1에서 파일 하나만 넣은 폴더를 스캔해 구성요소가 실제로 잡히는 것만 넣었다.
// (package.json, build.gradle, go.sum은 단독으로는 0개라서 제외 → unsupportedHint로 안내)
public final class DependencyFileDetector {

    // 소문자 파일명 → Syft가 인식하는 정확한 파일명
    private static final Map<String, String> EXACT_NAMES = Map.ofEntries(
            Map.entry("package-lock.json", "package-lock.json"),
            Map.entry("npm-shrinkwrap.json", "npm-shrinkwrap.json"),
            Map.entry("yarn.lock", "yarn.lock"),
            Map.entry("pnpm-lock.yaml", "pnpm-lock.yaml"),
            Map.entry("pipfile.lock", "Pipfile.lock"),
            Map.entry("poetry.lock", "poetry.lock"),
            Map.entry("pom.xml", "pom.xml"),
            Map.entry("gradle.lockfile", "gradle.lockfile"),
            Map.entry("go.mod", "go.mod"),
            Map.entry("cargo.lock", "Cargo.lock"),
            Map.entry("gemfile.lock", "Gemfile.lock"),
            Map.entry("composer.lock", "composer.lock")
    );

    // Java 패키지 파일: 안의 MANIFEST.MF / pom.properties로 이름·버전을 읽는다.
    private static final Set<String> ARCHIVE_EXTENSIONS = Set.of("jar", "war", "ear");

    // 올라와도 버전 정보가 없어서 분석이 안 되는 파일 → 업로드 단계에서 대신 올릴 파일을 안내한다.
    private static final Map<String, String> UNSUPPORTED_HINTS = Map.of(
            "package.json",
            "package.json만으로는 설치된 버전을 알 수 없어 분석할 수 없습니다. package-lock.json(또는 yarn.lock)을 올리거나 프로젝트를 ZIP으로 올려주세요.",
            "build.gradle",
            "build.gradle만으로는 버전을 읽을 수 없습니다. gradle.lockfile을 올리거나 프로젝트를 ZIP으로 올려주세요.",
            "build.gradle.kts",
            "build.gradle.kts만으로는 버전을 읽을 수 없습니다. gradle.lockfile을 올리거나 프로젝트를 ZIP으로 올려주세요.",
            "go.sum",
            "go.sum만으로는 분석할 수 없습니다. go.mod를 올리거나 프로젝트를 ZIP으로 올려주세요."
    );

    private DependencyFileDetector() {
    }

    // 의존성 파일이면 임시 폴더에 저장할 이름을, 아니면 null을 돌려준다.
    public static String canonicalName(String fileName) {
        if (fileName == null || fileName.isBlank()) {
            return null;
        }
        String lower = fileName.trim().toLowerCase(Locale.ROOT);

        String exact = EXACT_NAMES.get(lower);
        if (exact != null) {
            return exact;
        }

        // requirements.txt, requirements-dev.txt, dev-requirements.txt 등 (Syft 규칙: *requirements*.txt)
        if (lower.endsWith(".txt") && lower.contains("requirements")) {
            return lower;
        }

        int dot = lower.lastIndexOf('.');
        if (dot > 0 && ARCHIVE_EXTENSIONS.contains(lower.substring(dot + 1))) {
            // 파일명은 이미 sanitizeFilename을 거쳤지만, 임시 폴더 안에서만 쓰도록 안전한 문자만 남긴다.
            String safe = lower.replaceAll("[^a-z0-9._-]", "_");
            return safe.startsWith(".") ? "upload" + safe : safe;
        }

        return null;
    }

    public static boolean isDependencyFile(String fileName) {
        return canonicalName(fileName) != null;
    }

    // 분석할 수 없는 의존성 파일이면 안내 문구를, 아니면 null을 돌려준다.
    public static String unsupportedHint(String fileName) {
        if (fileName == null) {
            return null;
        }
        return UNSUPPORTED_HINTS.get(fileName.trim().toLowerCase(Locale.ROOT));
    }
}
