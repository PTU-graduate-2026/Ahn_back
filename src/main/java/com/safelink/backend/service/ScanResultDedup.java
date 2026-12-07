package com.safelink.backend.service;

import com.safelink.backend.entity.ScanResult;

import java.math.BigDecimal;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

// 같은 취약점이 여러 행으로 저장·표시되는 것을 막는다.
// Grype는 같은 CVE를 GitHub 권고(GHSA-…)와 NVD(CVE-…) 기록으로 각각 매칭할 때가 있어서,
// 화면에는 같은 "CVE 번호 + 패키지 + 버전"이 두 줄로 보이고 취약점 개수도 부풀려졌다.
// 기준: 같은 파일 · 같은 CVE 번호(없으면 취약점 ID) · 같은 패키지 이름 · 같은 버전이면 같은 취약점.
public final class ScanResultDedup {

    private ScanResultDedup() {
    }

    public static String key(ScanResult r) {
        String id = notBlank(r.getCveId()) ? r.getCveId() : nz(r.getVulnId());
        return r.getFileSeq() + "|" + id.toUpperCase(Locale.ROOT) + "|" + nz(r.getPkgName()) + "|" + nz(r.getPkgVersion());
    }

    // 입력 순서(처음 나온 위치)는 유지하고, 같은 취약점이면 더 정보가 좋은 행 하나만 남긴다.
    public static List<ScanResult> dedupe(List<ScanResult> results) {
        if (results == null || results.isEmpty()) {
            return results == null ? List.of() : results;
        }
        Map<String, ScanResult> kept = new LinkedHashMap<>();
        for (ScanResult r : results) {
            String k = key(r);
            ScanResult current = kept.get(k);
            if (current == null || isBetter(r, current)) {
                kept.put(k, r);
            }
        }
        return kept.size() == results.size() ? results : new ArrayList<>(kept.values());
    }

    // a가 b보다 남길 가치가 있으면 true
    // 우선순위: 심각도 높은 것 → 수정 버전 있는 것 → CVSS 높은 것 → 실제 악용(KEV) 표시 → 먼저 저장된 것
    public static boolean isBetter(ScanResult a, ScanResult b) {
        int sa = severityRank(a.getSeverity());
        int sb = severityRank(b.getSeverity());
        if (sa != sb) {
            return sa < sb;
        }
        boolean fa = notBlank(a.getFixedVer());
        boolean fb = notBlank(b.getFixedVer());
        if (fa != fb) {
            return fa;
        }
        int cvss = compareScore(a.getCvssScore(), b.getCvssScore());
        if (cvss != 0) {
            return cvss > 0;
        }
        boolean ka = "Y".equals(a.getKevYn());
        boolean kb = "Y".equals(b.getKevYn());
        if (ka != kb) {
            return ka;
        }
        if (a.getResultSeq() != null && b.getResultSeq() != null) {
            return a.getResultSeq() < b.getResultSeq();
        }
        return false;
    }

    private static int severityRank(String severity) {
        if (severity == null) {
            return 9;
        }
        switch (severity.toLowerCase(Locale.ROOT)) {
            case "critical": return 0;
            case "high": return 1;
            case "medium": return 2;
            case "low": return 3;
            case "negligible": return 4;
            default: return 5;
        }
    }

    private static int compareScore(BigDecimal a, BigDecimal b) {
        if (a == null && b == null) {
            return 0;
        }
        if (a == null) {
            return -1;
        }
        if (b == null) {
            return 1;
        }
        return a.compareTo(b);
    }

    private static boolean notBlank(String s) {
        return s != null && !s.isBlank();
    }

    private static String nz(String s) {
        return s == null ? "" : s;
    }
}
