package com.safelink.backend.service.policy;

import com.safelink.backend.entity.SbomComponent;
import com.safelink.backend.entity.ScanResult;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import java.math.BigDecimal;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * 분석 결과(취약점·구성요소)를 배포 정책에 비추어 BLOCK / REVIEW / PASS 로 판정한다.
 *
 * 예전에는 같은 판정 코드가 SbomFileService 안에 두 군데(목록 요약, 상세 화면)에 복사돼 있었다.
 * 규칙을 하나 늘릴 때마다 두 곳을 맞춰야 해서 이쪽으로 모았고, 기준값은 {@link PolicyProperties}로 뺐다.
 */
@Service
public class PolicyEvaluator {

    private final PolicyProperties props;

    @Autowired
    public PolicyEvaluator(PolicyProperties props) {
        this.props = props;
    }

    public PolicyEvaluation evaluate(List<ScanResult> results, List<SbomComponent> components) {
        List<Map<String, Object>> violations = new ArrayList<>();
        List<Map<String, Object>> passed = new ArrayList<>();

        long critical = countSeverity(results, "Critical");
        long high = countSeverity(results, "High");
        long medium = countSeverity(results, "Medium");
        long missingFix = results.stream().filter(r -> isBlank(r.getFixedVer())).count();
        long kev = results.stream().filter(r -> "Y".equalsIgnoreCase(trim(r.getKevYn()))).count();

        // 1) Critical 취약점 -> BLOCK
        if (critical > 0) {
            violations.add(item("CRITICAL_VULNERABILITY_BLOCK", "BLOCK", "Critical 취약점 발견",
                    "Critical 취약점 " + critical + "건이 발견되어 배포 차단 대상입니다."));
        } else {
            passed.add(item("CRITICAL_VULNERABILITY_BLOCK", "PASS", "Critical 취약점 없음",
                    "Critical 취약점이 발견되지 않았습니다."));
        }

        // 2) 금지 패키지 -> BLOCK
        List<String> banned = findBannedPackages(components);
        if (!banned.isEmpty()) {
            violations.add(item("BANNED_PACKAGE_BLOCK", "BLOCK", "금지 패키지 포함",
                    "금지 패키지가 포함되어 있습니다: " + String.join(", ", banned)));
        } else {
            passed.add(item("BANNED_PACKAGE_BLOCK", "PASS", "금지 패키지 없음",
                    "금지 패키지로 지정된 구성요소가 발견되지 않았습니다."));
        }

        // 3) 실제 악용 중(KEV) 취약점 -> 설정에 따라 BLOCK / REVIEW / 끔
        String kevAction = props.getKevAction();
        if ("BLOCK".equals(kevAction) || "REVIEW".equals(kevAction)) {
            String level = kevAction;
            if (kev > 0) {
                violations.add(item("KNOWN_EXPLOITED_" + level, level, "실제 악용 중인 취약점 포함",
                        "미국 CISA가 실제 공격에 악용 중이라고 등록(KEV)한 취약점이 " + kev + "건 있습니다."));
            } else {
                passed.add(item("KNOWN_EXPLOITED_" + level, "PASS", "실제 악용 취약점 없음",
                        "실제 공격에 악용 중인 것으로 등록(KEV)된 취약점이 발견되지 않았습니다."));
            }
        }

        // 4) CVSS 점수 기준 -> BLOCK (기본은 꺼 둠)
        double cvssLimit = props.getCvssBlockThreshold();
        if (cvssLimit > 0) {
            long overLimit = results.stream().filter(r -> cvssAtLeast(r.getCvssScore(), cvssLimit)).count();
            if (overLimit > 0) {
                violations.add(item("CVSS_THRESHOLD_BLOCK", "BLOCK", "CVSS 점수 기준 초과",
                        "CVSS " + cvssLimit + " 이상인 취약점이 " + overLimit + "건 있습니다."));
            } else {
                passed.add(item("CVSS_THRESHOLD_BLOCK", "PASS", "CVSS 점수 기준 통과",
                        "CVSS " + cvssLimit + " 이상인 취약점이 없습니다."));
            }
        }

        // 5) High 취약점이 기준 건수 이상 -> REVIEW
        int highLimit = props.getHighReviewThreshold();
        if (highLimit > 0) {
            if (high >= highLimit) {
                violations.add(item("HIGH_VULNERABILITY_REVIEW", "REVIEW", "High 취약점 기준 초과",
                        "High 취약점 " + high + "건으로 검토 기준 " + highLimit + "건 이상입니다."));
            } else {
                passed.add(item("HIGH_VULNERABILITY_REVIEW", "PASS", "High 취약점 기준 통과",
                        "High 취약점이 검토 기준(" + highLimit + "건) 미만입니다."));
            }
        }

        // 6) 주의 라이선스 -> REVIEW
        List<String> risky = findRiskyLicenses(components);
        if (!risky.isEmpty()) {
            violations.add(item("RISKY_LICENSE_REVIEW", "REVIEW", "주의 라이선스 포함",
                    "주의가 필요한 라이선스가 포함되어 라이선스 검토가 필요합니다: " + String.join(", ", risky)));
        } else {
            passed.add(item("RISKY_LICENSE_REVIEW", "PASS", "라이선스 정책 통과",
                    "주의 라이선스가 발견되지 않았습니다."));
        }

        // 7) 수정 버전을 알 수 없는 취약점 -> REVIEW
        if (missingFix > 0) {
            violations.add(item("MISSING_FIX_VERSION_REVIEW", "REVIEW", "수정 버전 미확인 항목 포함",
                    "수정 가능 버전이 확인되지 않은 취약점 " + missingFix + "건은 수동 검토가 필요합니다."));
        } else {
            passed.add(item("MISSING_FIX_VERSION_REVIEW", "PASS", "수정 버전 확인 완료",
                    "발견된 취약점에 수정 버전 정보가 포함되어 있습니다."));
        }

        boolean hasBlock = violations.stream().anyMatch(v -> "BLOCK".equals(v.get("level")));
        boolean hasReview = violations.stream().anyMatch(v -> "REVIEW".equals(v.get("level")));
        String decision = hasBlock ? "BLOCK" : hasReview ? "REVIEW" : "PASS";
        return new PolicyEvaluation(decision, critical, high, medium, missingFix, violations, passed);
    }

    // ---- 금지 패키지 ----

    List<String> findBannedPackages(List<SbomComponent> components) {
        List<String> found = new ArrayList<>();
        for (SbomComponent c : components) {
            String name = trim(c.getPkgName());
            String version = trim(c.getPkgVersion());
            for (String rule : props.getBannedPackages()) {
                if (matchesBannedRule(rule, name, version)) {
                    String label = name + "@" + version;
                    if (!found.contains(label)) found.add(label);
                    break;
                }
            }
        }
        return found;
    }

    /** rule: "name", "name@1.2.3", "name@<1.2.3" (<, <=, >, >=, = 지원) */
    static boolean matchesBannedRule(String rule, String name, String version) {
        if (rule == null || rule.trim().isEmpty() || name.isEmpty()) return false;
        String r = rule.trim();
        int at = r.indexOf('@');
        String ruleName = at < 0 ? r : r.substring(0, at).trim();
        if (!ruleName.equalsIgnoreCase(name)) return false;
        if (at < 0) return true; // 버전 조건이 없으면 그 이름은 전부 금지

        String cond = r.substring(at + 1).trim();
        String op = "=";
        if (cond.startsWith("<=") || cond.startsWith(">=")) { op = cond.substring(0, 2); cond = cond.substring(2).trim(); }
        else if (cond.startsWith("<") || cond.startsWith(">") || cond.startsWith("=")) { op = cond.substring(0, 1); cond = cond.substring(1).trim(); }
        if (cond.isEmpty() || version.isEmpty()) return false;

        int cmp = compareVersions(version, cond);
        switch (op) {
            case "<": return cmp < 0;
            case "<=": return cmp <= 0;
            case ">": return cmp > 0;
            case ">=": return cmp >= 0;
            default: return cmp == 0;
        }
    }

    /** 점·하이픈 등으로 나눠 숫자는 숫자끼리, 아니면 문자열로 비교한다. 모자란 자리는 0으로 본다. */
    static int compareVersions(String a, String b) {
        String[] pa = a.split("[.\\-+_]");
        String[] pb = b.split("[.\\-+_]");
        int n = Math.max(pa.length, pb.length);
        for (int i = 0; i < n; i++) {
            String x = i < pa.length ? pa[i] : "0";
            String y = i < pb.length ? pb[i] : "0";
            boolean nx = x.matches("\\d+"), ny = y.matches("\\d+");
            int c;
            if (nx && ny) c = new java.math.BigInteger(x).compareTo(new java.math.BigInteger(y));
            else c = x.compareToIgnoreCase(y);
            if (c != 0) return c < 0 ? -1 : 1;
        }
        return 0;
    }

    // ---- 라이선스 ----

    List<String> findRiskyLicenses(List<SbomComponent> components) {
        List<String> found = new ArrayList<>();
        for (SbomComponent c : components) {
            String license = trim(c.getLicense());
            if (license.isEmpty()) continue;
            String upper = license.toUpperCase(Locale.ROOT);
            for (String keyword : props.getRiskyLicenses()) {
                if (keyword != null && !keyword.trim().isEmpty() && upper.contains(keyword.trim().toUpperCase(Locale.ROOT))) {
                    if (!found.contains(license)) found.add(license);
                    break;
                }
            }
        }
        return found;
    }

    // ---- 보조 ----

    private static long countSeverity(List<ScanResult> results, String severity) {
        return results.stream().filter(r -> severity.equalsIgnoreCase(r.getSeverity())).count();
    }

    private static boolean cvssAtLeast(BigDecimal score, double limit) {
        return score != null && score.doubleValue() >= limit;
    }

    private static boolean isBlank(String s) {
        return s == null || s.trim().isEmpty();
    }

    private static String trim(String s) {
        return s == null ? "" : s.trim();
    }

    private static Map<String, Object> item(String ruleCode, String level, String title, String message) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("ruleCode", ruleCode);
        m.put("level", level);
        m.put("title", title);
        m.put("message", message);
        return m;
    }
}
