package com.safelink.backend.service.policy;

import java.util.List;
import java.util.Map;

/** 정책 판정 결과. violations / passedRules 의 항목 형식은 기존 API 응답과 같다. */
public class PolicyEvaluation {

    private final String decision;
    private final long criticalCount;
    private final long highCount;
    private final long mediumCount;
    private final long missingFixCount;
    private final List<Map<String, Object>> violations;
    private final List<Map<String, Object>> passedRules;

    public PolicyEvaluation(String decision, long criticalCount, long highCount, long mediumCount,
                            long missingFixCount, List<Map<String, Object>> violations,
                            List<Map<String, Object>> passedRules) {
        this.decision = decision;
        this.criticalCount = criticalCount;
        this.highCount = highCount;
        this.mediumCount = mediumCount;
        this.missingFixCount = missingFixCount;
        this.violations = violations;
        this.passedRules = passedRules;
    }

    /** BLOCK, REVIEW, PASS 중 하나 */
    public String getDecision() { return decision; }
    public boolean isBlock() { return "BLOCK".equals(decision); }
    public boolean isReview() { return "REVIEW".equals(decision); }
    public long getCriticalCount() { return criticalCount; }
    public long getHighCount() { return highCount; }
    public long getMediumCount() { return mediumCount; }
    public long getMissingFixCount() { return missingFixCount; }
    public List<Map<String, Object>> getViolations() { return violations; }
    public List<Map<String, Object>> getPassedRules() { return passedRules; }
}
