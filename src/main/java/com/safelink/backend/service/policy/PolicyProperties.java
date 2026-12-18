package com.safelink.backend.service.policy;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * 배포 정책 판정 기준. application.properties(또는 환경변수)로 바꿀 수 있다.
 *
 * <pre>
 * app.policy.high-review-threshold=5
 * app.policy.banned-packages=log4j-core@2.14.1,minimist@0.0.8
 * app.policy.risky-licenses=GPL,AGPL,LGPL
 * app.policy.kev-action=BLOCK
 * app.policy.cvss-block-threshold=0
 * </pre>
 *
 * banned-packages 항목 형식
 * <ul>
 *   <li>{@code name} : 버전과 상관없이 금지</li>
 *   <li>{@code name@1.2.3} : 그 버전만 금지</li>
 *   <li>{@code name@<1.2.3}, {@code <=}, {@code >}, {@code >=} : 버전 범위로 금지</li>
 * </ul>
 */
@Component
@ConfigurationProperties(prefix = "app.policy")
public class PolicyProperties {

    /** High 취약점이 이 건수 이상이면 REVIEW. 0 이하면 이 규칙을 끈다. */
    private int highReviewThreshold = 5;

    /** 금지 패키지 목록. 기본값은 예전 코드에 고정돼 있던 두 개. */
    private List<String> bannedPackages = new ArrayList<>(Arrays.asList("log4j-core@2.14.1", "minimist@0.0.8"));

    /** 라이선스 이름에 이 문자열이 들어 있으면(대소문자 무시) 주의 라이선스로 본다. */
    private List<String> riskyLicenses = new ArrayList<>(Arrays.asList("GPL", "AGPL", "LGPL"));

    /** 실제 악용 중(CISA KEV)인 취약점이 있을 때의 처리: BLOCK, REVIEW, OFF. */
    private String kevAction = "BLOCK";

    /** CVSS 점수가 이 값 이상인 취약점이 있으면 BLOCK. 0 이하면 이 규칙을 끈다. */
    private double cvssBlockThreshold = 0;

    public int getHighReviewThreshold() {
        return highReviewThreshold;
    }

    public void setHighReviewThreshold(int highReviewThreshold) {
        this.highReviewThreshold = highReviewThreshold;
    }

    public List<String> getBannedPackages() {
        return bannedPackages;
    }

    public void setBannedPackages(List<String> bannedPackages) {
        this.bannedPackages = bannedPackages == null ? new ArrayList<>() : bannedPackages;
    }

    public List<String> getRiskyLicenses() {
        return riskyLicenses;
    }

    public void setRiskyLicenses(List<String> riskyLicenses) {
        this.riskyLicenses = riskyLicenses == null ? new ArrayList<>() : riskyLicenses;
    }

    public String getKevAction() {
        return kevAction;
    }

    public void setKevAction(String kevAction) {
        this.kevAction = kevAction == null ? "OFF" : kevAction.trim().toUpperCase();
    }

    public double getCvssBlockThreshold() {
        return cvssBlockThreshold;
    }

    public void setCvssBlockThreshold(double cvssBlockThreshold) {
        this.cvssBlockThreshold = cvssBlockThreshold;
    }
}
