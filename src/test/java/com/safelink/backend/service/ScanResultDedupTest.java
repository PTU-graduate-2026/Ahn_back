package com.safelink.backend.service;

import com.safelink.backend.entity.ScanResult;
import org.junit.jupiter.api.Test;

import java.math.BigDecimal;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;

class ScanResultDedupTest {

    private ScanResult r(long seq, String vulnId, String cveId, String pkg, String ver, String severity, String fixed, String cvss) {
        ScanResult r = new ScanResult();
        r.setResultSeq(seq);
        r.setFileSeq(76L);
        r.setVulnId(vulnId);
        r.setCveId(cveId);
        r.setPkgName(pkg);
        r.setPkgVersion(ver);
        r.setSeverity(severity);
        r.setFixedVer(fixed);
        r.setCvssScore(cvss == null ? null : new BigDecimal(cvss));
        return r;
    }

    @Test
    void GHSA와_CVE로_따로_잡힌_같은_취약점은_하나로_합친다() {
        ScanResult ghsa = r(1, "GHSA-xxxx-yyyy-zzzz", "CVE-2026-54133", "mtdowling/jmespath.php", "2.6.0", "Critical", "2.9.1", null);
        ScanResult nvd = r(2, "CVE-2026-54133", "CVE-2026-54133", "mtdowling/jmespath.php", "2.6.0", "Critical", "2.9.1", "9.8");
        List<ScanResult> out = ScanResultDedup.dedupe(List.of(ghsa, nvd));
        assertEquals(1, out.size());
        assertSame(nvd, out.get(0)); // CVSS 점수가 있는 쪽을 남김
    }

    @Test
    void 패키지나_버전이_다르면_같은_CVE라도_따로_둔다() {
        ScanResult cli = r(1, "CVE-2026-109618", "CVE-2026-109618", "php8.2-cli", "8.2.7", "Critical", "8.2.35", null);
        ScanResult fpm = r(2, "CVE-2026-109618", "CVE-2026-109618", "php8.2-fpm", "8.2.7", "Critical", "8.2.35", null);
        assertEquals(2, ScanResultDedup.dedupe(List.of(cli, fpm)).size());
    }

    @Test
    void 심각도가_높고_수정_버전이_있는_행을_남긴다() {
        ScanResult low = r(1, "GHSA-a", "CVE-2022-1", "pkg", "1.0", "Medium", "", null);
        ScanResult high = r(2, "CVE-2022-1", "CVE-2022-1", "pkg", "1.0", "High", "", null);
        ScanResult fixed = r(3, "GHSA-b", "CVE-2022-1", "pkg", "1.0", "High", "1.1", null);
        List<ScanResult> out = ScanResultDedup.dedupe(List.of(low, high, fixed));
        assertEquals(1, out.size());
        assertSame(fixed, out.get(0));
    }

    @Test
    void CVE_번호가_없으면_취약점_ID로_구분한다() {
        ScanResult a = r(1, "GHSA-aaaa", "", "pkg", "1.0", "High", "", null);
        ScanResult b = r(2, "GHSA-bbbb", "", "pkg", "1.0", "High", "", null);
        assertEquals(2, ScanResultDedup.dedupe(List.of(a, b)).size());
    }
}
