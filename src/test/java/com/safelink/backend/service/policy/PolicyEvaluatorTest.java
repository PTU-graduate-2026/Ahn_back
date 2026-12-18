package com.safelink.backend.service.policy;

import com.safelink.backend.entity.SbomComponent;
import com.safelink.backend.entity.ScanResult;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.math.BigDecimal;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class PolicyEvaluatorTest {

    private PolicyProperties props;
    private PolicyEvaluator evaluator;

    @BeforeEach
    void setUp() {
        props = new PolicyProperties();
        evaluator = new PolicyEvaluator(props);
    }

    private static ScanResult vuln(String severity, String fixed, String kev, String cvss) {
        ScanResult r = new ScanResult();
        r.setPkgName("pkg");
        r.setPkgVersion("1.0.0");
        r.setSeverity(severity);
        r.setFixedVer(fixed);
        r.setKevYn(kev);
        if (cvss != null) r.setCvssScore(new BigDecimal(cvss));
        return r;
    }

    private static SbomComponent comp(String name, String version, String license) {
        SbomComponent c = new SbomComponent();
        c.setPkgName(name);
        c.setPkgVersion(version);
        c.setLicense(license);
        return c;
    }

    private PolicyEvaluation eval(List<ScanResult> r, SbomComponent... c) {
        return evaluator.evaluate(r, Arrays.asList(c));
    }

    private static boolean hasRule(PolicyEvaluation e, String code) {
        return e.getViolations().stream().anyMatch(v -> code.equals(v.get("ruleCode")));
    }

    @Test
    void cleanProjectPasses() {
        PolicyEvaluation e = eval(new ArrayList<>(), comp("lodash", "4.17.21", "MIT"));
        assertEquals("PASS", e.getDecision());
        assertTrue(e.getViolations().isEmpty());
    }

    @Test
    void criticalBlocks() {
        PolicyEvaluation e = eval(Arrays.asList(vuln("Critical", "1.1", "N", null)), comp("a", "1", "MIT"));
        assertEquals("BLOCK", e.getDecision());
        assertTrue(hasRule(e, "CRITICAL_VULNERABILITY_BLOCK"));
    }

    @Test
    void bannedExactVersionBlocksOnlyThatVersion() {
        assertEquals("BLOCK", eval(new ArrayList<>(), comp("log4j-core", "2.14.1", "Apache-2.0")).getDecision());
        assertEquals("PASS", eval(new ArrayList<>(), comp("log4j-core", "2.17.1", "Apache-2.0")).getDecision());
    }

    @Test
    void bannedRangeBlocks() {
        props.setBannedPackages(Arrays.asList("log4j-core@<2.17.1"));
        assertEquals("BLOCK", eval(new ArrayList<>(), comp("log4j-core", "2.9.0", "x")).getDecision());
        assertEquals("BLOCK", eval(new ArrayList<>(), comp("log4j-core", "2.14.1", "x")).getDecision());
        assertEquals("PASS", eval(new ArrayList<>(), comp("log4j-core", "2.17.1", "x")).getDecision());
        assertEquals("PASS", eval(new ArrayList<>(), comp("log4j-core", "2.20.0", "x")).getDecision());
    }

    @Test
    void bannedNameWithoutVersionBlocksEveryVersion() {
        props.setBannedPackages(Arrays.asList("event-stream"));
        assertEquals("BLOCK", eval(new ArrayList<>(), comp("event-stream", "3.3.6", "MIT")).getDecision());
    }

    @Test
    void versionComparisonIsNumeric() {
        assertTrue(PolicyEvaluator.compareVersions("2.9.0", "2.14.1") < 0);
        assertTrue(PolicyEvaluator.compareVersions("2.14", "2.14.0") == 0);
        assertTrue(PolicyEvaluator.compareVersions("10.0.0", "9.9.9") > 0);
    }

    @Test
    void highThresholdReviewAndConfigurable() {
        List<ScanResult> five = new ArrayList<>();
        for (int i = 0; i < 5; i++) five.add(vuln("High", "2.0", "N", null));
        assertEquals("REVIEW", eval(five, comp("a", "1", "MIT")).getDecision());

        props.setHighReviewThreshold(10);
        assertEquals("PASS", eval(five, comp("a", "1", "MIT")).getDecision());

        props.setHighReviewThreshold(0); // 규칙 끔
        assertEquals("PASS", eval(five, comp("a", "1", "MIT")).getDecision());
    }

    @Test
    void kevOnHighOnlyProjectBlocksByDefault() {
        // 예전에는 High 1건뿐이면 PASS 였던 경우
        PolicyEvaluation e = eval(Arrays.asList(vuln("High", "2.0", "Y", "8.1")), comp("a", "1", "MIT"));
        assertEquals("BLOCK", e.getDecision());
        assertTrue(hasRule(e, "KNOWN_EXPLOITED_BLOCK"));
    }

    @Test
    void kevActionReviewAndOff() {
        List<ScanResult> r = Arrays.asList(vuln("High", "2.0", "Y", null));
        props.setKevAction("REVIEW");
        PolicyEvaluation review = eval(r, comp("a", "1", "MIT"));
        assertEquals("REVIEW", review.getDecision());
        assertTrue(hasRule(review, "KNOWN_EXPLOITED_REVIEW"));

        props.setKevAction("OFF");
        assertEquals("PASS", eval(r, comp("a", "1", "MIT")).getDecision());
    }

    @Test
    void cvssThresholdBlocksWhenEnabled() {
        List<ScanResult> r = Arrays.asList(vuln("High", "2.0", "N", "8.8"));
        assertEquals("PASS", eval(r, comp("a", "1", "MIT")).getDecision()); // 기본은 꺼짐
        props.setCvssBlockThreshold(8.0);
        PolicyEvaluation e = eval(r, comp("a", "1", "MIT"));
        assertEquals("BLOCK", e.getDecision());
        assertTrue(hasRule(e, "CVSS_THRESHOLD_BLOCK"));
        props.setCvssBlockThreshold(9.0);
        assertEquals("PASS", eval(r, comp("a", "1", "MIT")).getDecision());
    }

    @Test
    void riskyLicenseReviewAndConfigurable() {
        assertEquals("REVIEW", eval(new ArrayList<>(), comp("a", "1", "GPL-3.0")).getDecision());
        props.setRiskyLicenses(Arrays.asList("SSPL"));
        assertEquals("PASS", eval(new ArrayList<>(), comp("a", "1", "GPL-3.0")).getDecision());
        assertEquals("REVIEW", eval(new ArrayList<>(), comp("a", "1", "SSPL-1.0")).getDecision());
    }

    @Test
    void missingFixVersionReviews() {
        PolicyEvaluation e = eval(Arrays.asList(vuln("Medium", "", "N", null)), comp("a", "1", "MIT"));
        assertEquals("REVIEW", e.getDecision());
        assertTrue(hasRule(e, "MISSING_FIX_VERSION_REVIEW"));
    }

    @Test
    void blockWinsOverReview() {
        PolicyEvaluation e = eval(Arrays.asList(vuln("Critical", "", "N", null)), comp("a", "1", "GPL"));
        assertEquals("BLOCK", e.getDecision());
        assertEquals(1L, e.getCriticalCount());
    }
}
