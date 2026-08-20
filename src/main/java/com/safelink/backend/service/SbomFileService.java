package com.safelink.backend.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.safelink.backend.dto.ApiResponse;
import com.safelink.backend.exception.FileAccessDeniedException;
import com.safelink.backend.entity.SbomComponent;
import com.safelink.backend.entity.SbomFile;
import com.safelink.backend.entity.ScanResult;
import com.safelink.backend.Repository.MemberRepository;
import com.safelink.backend.Repository.SbomComponentRepository;
import com.safelink.backend.Repository.SbomFileRepository;
import com.safelink.backend.Repository.ScanResultRepository;
import com.safelink.backend.entity.Member;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.web.multipart.MultipartFile;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.transform.OutputKeys;
import javax.xml.transform.TransformerFactory;
import javax.xml.transform.dom.DOMSource;
import javax.xml.transform.stream.StreamResult;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.zip.ZipEntry;
import java.util.stream.Collectors;
import java.util.zip.ZipInputStream;
import java.util.zip.ZipOutputStream;
import java.util.concurrent.CompletableFuture;

@Service
public class SbomFileService {

    @Autowired
    private SbomFileRepository sbomFileRepository;

    @Autowired
    private SbomComponentRepository sbomComponentRepository;

    @Autowired
    private ScanResultRepository scanResultRepository;

    @Autowired
    private MemberRepository memberRepository;

    @Autowired
    private JavaMailSender mailSender;

    // Grype 취약점 DB 캐시 경로. 기본값은 배포 서버(EC2)의 EBS 마운트 경로(/mnt/grype-cache).
    // resolveGrypeCacheDir()에서 이 경로를 못 쓰는 환경이면 자동으로 홈 디렉토리 밑으로 대체함.
    @Value("${app.grype.cache-dir}")
    private String configuredGrypeCacheDir;

    private volatile String resolvedGrypeCacheDir;

    // /mnt/grype-cache를 만들고 쓸 수 있으면 그대로 쓰고, 아니면(로컬 macOS처럼 /mnt 자체가
    // read-only인 경우) 홈 디렉토리 밑으로 자동 대체. 한 번 계산한 값은 재사용.
    private String resolveGrypeCacheDir() {
        if (resolvedGrypeCacheDir != null) {
            return resolvedGrypeCacheDir;
        }
        synchronized (this) {
            if (resolvedGrypeCacheDir != null) {
                return resolvedGrypeCacheDir;
            }
            File configured = new File(configuredGrypeCacheDir);
            boolean usable = (configured.exists() || configured.mkdirs()) && configured.canWrite();
            if (usable) {
                resolvedGrypeCacheDir = configuredGrypeCacheDir;
            } else {
                String fallback = System.getProperty("user.home") + "/.cache/grype";
                new File(fallback).mkdirs();
                System.out.println("[grype-cache] '" + configuredGrypeCacheDir + "' 사용 불가 -> '" + fallback + "'로 대체");
                resolvedGrypeCacheDir = fallback;
            }
            return resolvedGrypeCacheDir;
        }
    }

    public ApiResponse uploadFile(MultipartFile file, Long membSeq) {
        try {
            // 1. 저장할 폴더 경로
            String uploadDir = "/tmp/sbom-uploads/";
            File dir = new File(uploadDir);
            if (!dir.exists()) dir.mkdirs();

            // 2. 파일 이름 중복 방지 (UUID 사용)
            String originalName = file.getOriginalFilename();
            String savedName = UUID.randomUUID() + "_" + originalName;
            String filePath = uploadDir + savedName;

            // 3. 파일 저장
            file.transferTo(new File(filePath));

            // 4. DB에 파일 정보 저장
            SbomFile sbomFile = new SbomFile();
            sbomFile.setMembSeq(membSeq);
            sbomFile.setFileNm(originalName);
            sbomFile.setFilePath(filePath);
            sbomFile.setFileSize(file.getSize());
            sbomFile.setStatus("ANALYZING");
            sbomFileRepository.save(sbomFile);

            Long fileSeq = sbomFile.getFileSeq();
            CompletableFuture.runAsync(() -> analyzeFileInBackground(filePath, originalName, fileSeq));

            Map<String, Object> data = new HashMap<>();
            data.put("fileSeq", fileSeq);
            data.put("fileName", originalName);
            data.put("status", "ANALYZING");

            return new ApiResponse(true, "파일 업로드 성공! 분석은 백그라운드에서 진행 중입니다.", data);

        } catch (Exception e) {
            return new ApiResponse(false, "파일 업로드 또는 분석 실패: " + e.getMessage());
        }
    }

    // fileSeq가 requesterMembSeq 소유인지 확인. 존재하지 않거나 남의 파일이면 예외.
    // (없는 fileSeq와 남의 fileSeq를 같은 방식으로 다뤄서, 존재 여부로 다른 사람 파일 유무를 추측 못 하게 한다)
    private SbomFile requireOwnedFile(Long fileSeq, Long requesterMembSeq) {
        SbomFile file = sbomFileRepository.findById(fileSeq)
                .orElseThrow(() -> new FileAccessDeniedException("파일 정보를 찾을 수 없습니다."));
        if (!file.getMembSeq().equals(requesterMembSeq)) {
            throw new FileAccessDeniedException("본인 소유의 파일만 조회할 수 있습니다.");
        }
        return file;
    }

    public ApiResponse getScanResults(Long fileSeq, Long requesterMembSeq) {
        requireOwnedFile(fileSeq, requesterMembSeq);
        List<ScanResult> results = scanResultRepository.findByFileSeq(fileSeq);

        Map<String, Object> data = new HashMap<>();
        data.put("fileSeq", fileSeq);
        data.put("scanCount", results.size());
        data.put("results", results);

        return new ApiResponse(true, "분석 결과 조회 성공", data);
    }

    public ApiResponse getFileStatus(Long fileSeq, Long requesterMembSeq) {
        SbomFile file = requireOwnedFile(fileSeq, requesterMembSeq);

        Map<String, Object> data = new HashMap<>();
        data.put("fileSeq", file.getFileSeq());
        data.put("fileName", file.getFileNm());
        data.put("status", file.getStatus());
        data.put("uploadDate", file.getUploadDt());
        data.put("scanCount", scanResultRepository.findByFileSeq(fileSeq).size());
        data.put("componentCount", sbomComponentRepository.findByFileSeq(fileSeq).size());

        return new ApiResponse(true, "파일 분석 상태 조회 성공", data);
    }

    public ApiResponse getComponents(Long fileSeq, Long requesterMembSeq) {
        requireOwnedFile(fileSeq, requesterMembSeq);
        List<SbomComponent> components = sbomComponentRepository.findByFileSeq(fileSeq);

        Map<String, Object> data = new HashMap<>();
        data.put("fileSeq", fileSeq);
        data.put("componentCount", components.size());
        data.put("components", components);

        return new ApiResponse(true, "구성요소 조회 성공", data);
    }
    public ApiResponse getFiles(Long membSeq) {
        List<SbomFile> files = findFilesForMember(membSeq);
        List<Map<String, Object>> fileList = new ArrayList<>();

        for (SbomFile file : files) {
            List<ScanResult> results = scanResultRepository.findByFileSeq(file.getFileSeq());
            List<SbomComponent> components = sbomComponentRepository.findByFileSeq(file.getFileSeq());

            Map<String, Object> item = new LinkedHashMap<>();
            item.put("fileSeq", file.getFileSeq());
            item.put("fileName", file.getFileNm());
            item.put("fileSize", file.getFileSize());
            item.put("status", file.getStatus());
            item.put("uploadDate", file.getUploadDt());
            item.put("componentCount", components.size());
            item.put("criticalCount", countSeverity(results, "Critical"));
            item.put("highCount", countSeverity(results, "High"));
            item.put("mediumCount", countSeverity(results, "Medium"));
            item.put("lowCount", countSeverity(results, "Low"));
            item.put("totalFindings", results.size());
            item.putAll(buildPolicySummary(results, components));

            fileList.add(item);
        }

        Map<String, Object> data = new HashMap<>();
        data.put("files", fileList);

        return new ApiResponse(true, "파일 분석 목록 조회 성공", data);
    }

    public ApiResponse getDashboardSummary(Long membSeq) {
        List<SbomFile> files = findFilesForMember(membSeq);
        Set<Long> fileSeqs = files.stream()
                .map(SbomFile::getFileSeq)
                .collect(Collectors.toSet());
        List<ScanResult> allResults = scanResultRepository.findAll().stream()
                .filter(result -> fileSeqs.contains(result.getFileSeq()))
                .collect(Collectors.toList());
        List<SbomComponent> allComponents = sbomComponentRepository.findAll().stream()
                .filter(component -> fileSeqs.contains(component.getFileSeq()))
                .collect(Collectors.toList());
        List<Map<String, Object>> latestFiles = new ArrayList<>();
        List<Map<String, Object>> riskyFiles = new ArrayList<>();

        long criticalCount = countSeverity(allResults, "Critical");
        long highCount = countSeverity(allResults, "High");
        long mediumCount = countSeverity(allResults, "Medium");
        long lowCount = countSeverity(allResults, "Low");
        long doneCount = files.stream().filter(file -> "DONE".equalsIgnoreCase(file.getStatus())).count();
        long failedCount = files.stream().filter(file -> "FAILED".equalsIgnoreCase(file.getStatus())).count();
        long analyzingCount = files.stream().filter(file -> "ANALYZING".equalsIgnoreCase(file.getStatus())).count();

        for (int i = 0; i < Math.min(5, files.size()); i++) {
            latestFiles.add(buildFileSummary(files.get(i)));
        }

        files.stream()
                .map(this::buildFileSummary)
                .sorted((left, right) -> Long.compare(
                        ((Number) right.get("riskScore")).longValue(),
                        ((Number) left.get("riskScore")).longValue()
                ))
                .limit(5)
                .forEach(riskyFiles::add);

        Map<String, Object> data = new HashMap<>();
        data.put("totalFiles", files.size());
        data.put("doneCount", doneCount);
        data.put("failedCount", failedCount);
        data.put("analyzingCount", analyzingCount);
        data.put("totalComponents", allComponents.size());
        data.put("totalFindings", allResults.size());
        data.put("criticalCount", criticalCount);
        data.put("highCount", highCount);
        data.put("mediumCount", mediumCount);
        data.put("lowCount", lowCount);
        data.put("latestFiles", latestFiles);
        data.put("riskyFiles", riskyFiles);

        return new ApiResponse(true, "대시보드 요약 조회 성공", data);
    }


    private List<SbomFile> findFilesForMember(Long membSeq) {
        // membSeq는 컨트롤러에서 세션값만 넘어오도록 강제되어 있어 null이면 버그다.
        // 과거엔 null일 때 전체 회원 파일을 반환하는 버그가 있었음 (모든 유저 데이터 노출) - 절대 되살리지 말 것.
        if (membSeq == null) {
            return List.of();
        }
        return sbomFileRepository.findByMembSeqOrderByUploadDtDesc(membSeq);
    }

    private Map<String, Object> buildFileSummary(SbomFile file) {
        List<ScanResult> results = scanResultRepository.findByFileSeq(file.getFileSeq());
        List<SbomComponent> components = sbomComponentRepository.findByFileSeq(file.getFileSeq());
        long criticalCount = countSeverity(results, "Critical");
        long highCount = countSeverity(results, "High");
        long mediumCount = countSeverity(results, "Medium");
        long lowCount = countSeverity(results, "Low");
        long riskScore = criticalCount * 10 + highCount * 5 + mediumCount * 2 + lowCount;

        Map<String, Object> item = new LinkedHashMap<>();
        item.put("fileSeq", file.getFileSeq());
        item.put("fileName", file.getFileNm());
        item.put("fileSize", file.getFileSize());
        item.put("status", file.getStatus());
        item.put("uploadDate", file.getUploadDt());
        item.put("componentCount", components.size());
        item.put("criticalCount", criticalCount);
        item.put("highCount", highCount);
        item.put("mediumCount", mediumCount);
        item.put("lowCount", lowCount);
        item.put("totalFindings", results.size());
        item.put("riskScore", riskScore);
        item.putAll(buildPolicySummary(results, components));
        return item;
    }

    private Map<String, Object> buildPolicySummary(List<ScanResult> results, List<SbomComponent> components) {
        long criticalCount = countSeverity(results, "Critical");
        long highCount = countSeverity(results, "High");
        long missingFixCount = results.stream()
                .filter(result -> safeText(result.getFixedVer()).isBlank())
                .count();

        Set<String> bannedPackages = Set.of("log4j-core@2.14.1", "minimist@0.0.8");
        boolean hasBannedPackage = components.stream()
                .map(component -> safeText(component.getPkgName()) + "@" + safeText(component.getPkgVersion()))
                .anyMatch(bannedPackages::contains);

        boolean hasRiskyLicense = components.stream()
                .map(component -> safeText(component.getLicense()).toUpperCase())
                .anyMatch(license -> license.contains("GPL") || license.contains("AGPL") || license.contains("LGPL"));

        String decision;
        String decisionLabel;
        String policySummary;

        if (criticalCount > 0 || hasBannedPackage) {
            decision = "BLOCK";
            decisionLabel = "배포 차단";
            policySummary = "Critical 취약점 또는 금지 패키지가 있어 배포 전 수정이 필요합니다.";
        } else if (highCount >= 5 || hasRiskyLicense || missingFixCount > 0) {
            decision = "REVIEW";
            decisionLabel = "검토 필요";
            policySummary = "차단 대상은 아니지만 보안/라이선스 검토가 필요합니다.";
        } else {
            decision = "PASS";
            decisionLabel = "정책 통과";
            policySummary = "현재 기본 정책 기준을 통과했습니다.";
        }

        Map<String, Object> policy = new LinkedHashMap<>();
        policy.put("policyDecision", decision);
        policy.put("policyDecisionLabel", decisionLabel);
        policy.put("policySummary", policySummary);
        return policy;
    }

    private long countSeverity(List<ScanResult> results, String severity) {
        return results.stream()
                .filter(result -> severity.equalsIgnoreCase(result.getSeverity()))
                .count();
    }
    public ApiResponse getFixPlan(Long fileSeq, Long requesterMembSeq) {
        requireOwnedFile(fileSeq, requesterMembSeq);
        List<ScanResult> results = scanResultRepository.findByFileSeq(fileSeq);
        List<Map<String, Object>> fixes = new ArrayList<>();
        Set<String> addedKeys = new HashSet<>();
        int autoFixCount = 0;
        int manualCheckCount = 0;

        for (ScanResult result : results) {
            String key = String.join(
                    "|",
                    safeText(result.getPkgName()),
                    safeText(result.getPkgVersion()),
                    safeText(result.getFixedVer()),
                    safeText(result.getPkgType())
            );

            if (addedKeys.contains(key)) {
                continue;
            }
            addedKeys.add(key);

            boolean hasFixedVersion = result.getFixedVer() != null && !result.getFixedVer().isBlank();
            boolean autoApplicable = hasFixedVersion && isAutoApplicablePackage(result.getPkgType());
            if (autoApplicable) {
                autoFixCount++;
            } else {
                manualCheckCount++;
            }

            Map<String, Object> item = new LinkedHashMap<>();
            item.put("pkgName", result.getPkgName());
            item.put("pkgType", result.getPkgType());
            item.put("currentVersion", result.getPkgVersion());
            item.put("targetVersion", hasFixedVersion ? result.getFixedVer() : "확인 필요");
            item.put("severity", result.getSeverity());
            item.put("vulnId", !safeText(result.getCveId()).isBlank() ? result.getCveId() : result.getVulnId());
            item.put("autoApplicable", autoApplicable);
            item.put("targetFile", getTargetFile(result.getPkgType()));
            item.put("action", getFixAction(result));
            fixes.add(item);
        }

        Map<String, Object> data = new HashMap<>();
        data.put("fileSeq", fileSeq);
        data.put("autoFixCount", autoFixCount);
        data.put("manualCheckCount", manualCheckCount);
        data.put("fixes", fixes);

        return new ApiResponse(true, "수정안 생성 성공", data);
    }


    public ApiResponse getPolicyResult(Long fileSeq, Long requesterMembSeq) {
        requireOwnedFile(fileSeq, requesterMembSeq);
        List<ScanResult> results = scanResultRepository.findByFileSeq(fileSeq);
        List<SbomComponent> components = sbomComponentRepository.findByFileSeq(fileSeq);
        List<Map<String, Object>> violations = new ArrayList<>();
        List<Map<String, Object>> passedRules = new ArrayList<>();

        long criticalCount = countSeverity(results, "Critical");
        long highCount = countSeverity(results, "High");
        long mediumCount = countSeverity(results, "Medium");
        long missingFixCount = results.stream()
                .filter(result -> safeText(result.getFixedVer()).isBlank())
                .count();

        Set<String> bannedPackages = Set.of("log4j-core@2.14.1", "minimist@0.0.8");
        List<String> detectedBannedPackages = components.stream()
                .map(component -> safeText(component.getPkgName()) + "@" + safeText(component.getPkgVersion()))
                .filter(bannedPackages::contains)
                .distinct()
                .collect(Collectors.toList());

        List<String> riskyLicenses = components.stream()
                .map(component -> safeText(component.getLicense()))
                .filter(license -> !license.isBlank())
                .filter(license -> {
                    String normalized = license.toUpperCase();
                    return normalized.contains("GPL") || normalized.contains("AGPL") || normalized.contains("LGPL");
                })
                .distinct()
                .collect(Collectors.toList());

        if (criticalCount > 0) {
            violations.add(policyItem(
                    "CRITICAL_VULNERABILITY_BLOCK",
                    "BLOCK",
                    "Critical 취약점 발견",
                    "Critical 취약점 " + criticalCount + "건이 발견되어 배포 차단 대상입니다."
            ));
        } else {
            passedRules.add(policyItem("CRITICAL_VULNERABILITY_BLOCK", "PASS", "Critical 취약점 없음", "Critical 취약점이 발견되지 않았습니다."));
        }

        if (!detectedBannedPackages.isEmpty()) {
            violations.add(policyItem(
                    "BANNED_PACKAGE_BLOCK",
                    "BLOCK",
                    "금지 패키지 포함",
                    "금지 패키지가 포함되어 있습니다: " + String.join(", ", detectedBannedPackages)
            ));
        } else {
            passedRules.add(policyItem("BANNED_PACKAGE_BLOCK", "PASS", "금지 패키지 없음", "현재 기본 금지 패키지는 발견되지 않았습니다."));
        }

        if (highCount >= 5) {
            violations.add(policyItem(
                    "HIGH_VULNERABILITY_REVIEW",
                    "REVIEW",
                    "High 취약점 기준 초과",
                    "High 취약점 " + highCount + "건으로 검토 기준 5건을 초과했습니다."
            ));
        } else {
            passedRules.add(policyItem("HIGH_VULNERABILITY_REVIEW", "PASS", "High 취약점 기준 통과", "High 취약점이 검토 기준 미만입니다."));
        }

        if (!riskyLicenses.isEmpty()) {
            violations.add(policyItem(
                    "RISKY_LICENSE_REVIEW",
                    "REVIEW",
                    "주의 라이선스 포함",
                    "GPL 계열 라이선스가 포함되어 라이선스 검토가 필요합니다: " + String.join(", ", riskyLicenses)
            ));
        } else {
            passedRules.add(policyItem("RISKY_LICENSE_REVIEW", "PASS", "라이선스 정책 통과", "GPL 계열 라이선스가 발견되지 않았습니다."));
        }

        if (missingFixCount > 0) {
            violations.add(policyItem(
                    "MISSING_FIX_VERSION_REVIEW",
                    "REVIEW",
                    "수정 버전 미확인 항목 포함",
                    "수정 가능 버전이 확인되지 않은 취약점 " + missingFixCount + "건은 수동 검토가 필요합니다."
            ));
        } else {
            passedRules.add(policyItem("MISSING_FIX_VERSION_REVIEW", "PASS", "수정 버전 확인 완료", "발견된 취약점에 수정 버전 정보가 포함되어 있습니다."));
        }

        boolean hasBlock = violations.stream().anyMatch(item -> "BLOCK".equals(item.get("level")));
        boolean hasReview = violations.stream().anyMatch(item -> "REVIEW".equals(item.get("level")));
        String decision = hasBlock ? "BLOCK" : hasReview ? "REVIEW" : "PASS";
        String decisionLabel = hasBlock ? "배포 차단" : hasReview ? "검토 필요" : "통과";
        String summary = hasBlock
                ? "정책 기준을 위반한 항목이 있어 배포 전 수정이 필요합니다."
                : hasReview
                ? "차단 대상은 아니지만 배포 전 보안/라이선스 검토가 필요합니다."
                : "현재 기본 정책 기준을 통과했습니다.";

        Map<String, Object> data = new LinkedHashMap<>();
        data.put("fileSeq", fileSeq);
        data.put("decision", decision);
        data.put("decisionLabel", decisionLabel);
        data.put("summary", summary);
        data.put("criticalCount", criticalCount);
        data.put("highCount", highCount);
        data.put("mediumCount", mediumCount);
        data.put("missingFixCount", missingFixCount);
        data.put("violations", violations);
        data.put("passedRules", passedRules);

        return new ApiResponse(true, "정책 판정 조회 성공", data);
    }

    private Map<String, Object> policyItem(String ruleCode, String level, String title, String message) {
        Map<String, Object> item = new LinkedHashMap<>();
        item.put("ruleCode", ruleCode);
        item.put("level", level);
        item.put("title", title);
        item.put("message", message);
        return item;
    }

    public Path createFixedZip(Long fileSeq, Long requesterMembSeq) {
        try {
            SbomFile sbomFile = requireOwnedFile(fileSeq, requesterMembSeq);

            String originalName = safeText(sbomFile.getFileNm()).toLowerCase();
            if (!originalName.endsWith(".zip")) {
                throw new IllegalArgumentException("ZIP 업로드 파일만 자동 수정 ZIP을 만들 수 있습니다.");
            }

            Map<String, String> npmFixVersions = getBestFixVersions(fileSeq, Set.of("npm"));
            Map<String, String> javaFixVersions = getBestFixVersions(fileSeq, Set.of("java", "java-archive"));
            if (npmFixVersions.isEmpty() && javaFixVersions.isEmpty()) {
                throw new IllegalArgumentException("자동 수정 가능한 취약점이 없습니다.");
            }

            Path extractDir = Files.createTempDirectory("sbom-fix-source-");
            unzipSafely(Path.of(sbomFile.getFilePath()), extractDir);

            int changedFiles = applyNpmFixes(extractDir, npmFixVersions);
            changedFiles += applyMavenFixes(extractDir, javaFixVersions);
            if (changedFiles == 0) {
                throw new IllegalArgumentException("수정할 package.json, package-lock.json 또는 pom.xml을 찾지 못했습니다.");
            }

            Path outputZip = Files.createTempFile("fixed-" + fileSeq + "-", ".zip");
            zipDirectory(extractDir, outputZip);
            return outputZip;
        } catch (FileAccessDeniedException e) {
            // 소유권 오류는 그대로 던져서 GlobalExceptionHandler가 403으로 응답하게 한다.
            // (아래 catch (Exception e)에 잡히면 500으로 뭉개져서 구분이 안 됨)
            throw e;
        } catch (Exception e) {
            throw new RuntimeException("수정된 ZIP 생성 실패: " + e.getMessage(), e);
        }
    }

    private void analyzeFileInBackground(String filePath, String originalName, Long fileSeq) {
        try {
            analyzeFile(filePath, originalName, fileSeq);
            updateFileStatus(fileSeq, "DONE");
        } catch (Exception e) {
            System.err.println("[SBOM ANALYSIS FAILED] fileSeq=" + fileSeq + " error=" + e.getMessage());
            e.printStackTrace();
            updateFileStatus(fileSeq, "FAILED");
        }
    }

    private void updateFileStatus(Long fileSeq, String status) {
        sbomFileRepository.findById(fileSeq).ifPresent(file -> {
            file.setStatus(status);
            sbomFileRepository.save(file);
        });
    }

    private int analyzeFile(String filePath, String originalName, Long fileSeq) {
        String lowerName = originalName == null ? "" : originalName.toLowerCase();

        try {
            if (lowerName.endsWith(".zip")) {
                Path extractDir = Files.createTempDirectory("sbom-extract-");
                unzipSafely(Path.of(filePath), extractDir);

                Path generatedSbom = Files.createTempFile("syft-sbom-", ".json");
                runSyft(extractDir, generatedSbom);
                saveComponents(generatedSbom.toString(), fileSeq);
                return runGrype(generatedSbom.toString(), fileSeq);
            }

            if (
                    lowerName.endsWith(".json")
                            || lowerName.endsWith(".xml")
                            || lowerName.endsWith(".spdx")
                            || lowerName.endsWith(".cdx")
                            || lowerName.endsWith(".yaml")
                            || lowerName.endsWith(".yml")
            ) {
                saveComponents(filePath, fileSeq);
                return runGrype(filePath, fileSeq);
            }

            throw new IllegalArgumentException("지원하지 않는 파일 형식입니다: " + originalName);
        } catch (Exception e) {
            throw new RuntimeException("분석 실패: " + e.getMessage(), e);
        }
    }

    private void unzipSafely(Path zipPath, Path targetDir) throws IOException {
        try (ZipInputStream zis = new ZipInputStream(Files.newInputStream(zipPath))) {
            ZipEntry entry;
            while ((entry = zis.getNextEntry()) != null) {
                Path resolvedPath = targetDir.resolve(entry.getName()).normalize();

                if (!resolvedPath.startsWith(targetDir)) {
                    throw new IOException("잘못된 ZIP 경로가 포함되어 있습니다: " + entry.getName());
                }

                if (entry.isDirectory()) {
                    Files.createDirectories(resolvedPath);
                } else {
                    Files.createDirectories(resolvedPath.getParent());
                    Files.copy(zis, resolvedPath, StandardCopyOption.REPLACE_EXISTING);
                }

                zis.closeEntry();
            }
        }
    }

    private void runSyft(Path sourceDir, Path outputSbomPath) throws IOException, InterruptedException {
        ProcessBuilder pb = new ProcessBuilder(
                "/usr/local/bin/syft",
                sourceDir.toString(),
                "-o",
                "cyclonedx-json=" + outputSbomPath
        );
        pb.redirectErrorStream(true);
        Process process = pb.start();
        String output = readProcessOutput(process.getInputStream());
        int exitCode = process.waitFor();

        if (exitCode != 0) {
            throw new RuntimeException("Syft 실행 실패: " + output);
        }
    }

    private int runGrype(String sbomPath, Long fileSeq) throws IOException, InterruptedException {
        // Grype 실행 (JSON 형식으로 결과 받기)
        ProcessBuilder pb = new ProcessBuilder(
                "/usr/local/bin/grype", "sbom:" + sbomPath, "-o", "json"
        );
        pb.environment().put("GRYPE_DB_CACHE_DIR", resolveGrypeCacheDir());
        pb.redirectErrorStream(true);
        Process process = pb.start();
        String output = readProcessOutput(process.getInputStream());
        int exitCode = process.waitFor();

        if (exitCode != 0) {
            throw new RuntimeException("Grype 실행 실패: " + output);
        }

        // 결과 JSON 파싱 (Leading zeroes 허용)
        ObjectMapper mapper = new ObjectMapper()
                .configure(com.fasterxml.jackson.core.JsonParser.Feature.ALLOW_NUMERIC_LEADING_ZEROS, true);
        JsonNode root = mapper.readTree(output);
        JsonNode matches = root.path("matches");

        // 각 취약점을 DB에 저장
        int scanCount = 0;
        for (JsonNode match : matches) {
            JsonNode vulnerability = match.path("vulnerability");
            ScanResult result = new ScanResult();
            result.setFileSeq(fileSeq);
            result.setVulnId(vulnerability.path("id").asText());
            result.setCveId(findCveId(match));
            result.setSource(vulnerability.path("dataSource").asText(""));
            result.setPkgName(match.path("artifact").path("name").asText());
            result.setPkgType(match.path("artifact").path("type").asText(""));
            result.setPkgVersion(match.path("artifact").path("version").asText());
            result.setSeverity(vulnerability.path("severity").asText());
            result.setFixedVer(
                    vulnerability.path("fix").path("versions")
                            .path(0).asText("")
            );
            scanResultRepository.save(result);
            scanCount++;
        }

        return scanCount;
    }

    private int saveComponents(String sbomPath, Long fileSeq) throws IOException {
        ObjectMapper mapper = new ObjectMapper();
        JsonNode root = mapper.readTree(new File(sbomPath));
        JsonNode components = root.path("components");

        if (!components.isArray()) {
            return 0;
        }

        int componentCount = 0;
        for (JsonNode component : components) {
            String pkgName = component.path("name").asText("");
            String pkgVersion = component.path("version").asText("");
            String pkgType = normalizeComponentType(component);

            if (shouldSkipComponent(pkgName, pkgVersion, pkgType)) {
                continue;
            }

            SbomComponent sbomComponent = new SbomComponent();
            sbomComponent.setFileSeq(fileSeq);
            sbomComponent.setPkgName(pkgName);
            sbomComponent.setPkgVersion(pkgVersion);
            sbomComponent.setPkgType(pkgType);
            sbomComponent.setLicense(findLicense(component));
            sbomComponentRepository.save(sbomComponent);
            componentCount++;
        }

        return componentCount;
    }

    private boolean shouldSkipComponent(String pkgName, String pkgVersion, String pkgType) {
        if (pkgName.isBlank()) {
            return true;
        }

        if ("file".equals(pkgType)) {
            return true;
        }

        return pkgVersion.isBlank() && (
                pkgName.endsWith("package-lock.json")
                        || pkgName.endsWith("pom.xml")
                        || pkgName.endsWith("build.gradle")
                        || pkgName.endsWith("build.gradle.kts")
        );
    }

    private String normalizeComponentType(JsonNode component) {
        String purl = component.path("purl").asText("");
        if (purl.startsWith("pkg:npm/")) {
            return "npm";
        }
        if (purl.startsWith("pkg:maven/")) {
            return "java";
        }
        if (purl.startsWith("pkg:pypi/")) {
            return "python";
        }
        if (purl.startsWith("pkg:golang/")) {
            return "go";
        }
        if (purl.startsWith("pkg:gem/")) {
            return "ruby";
        }

        return component.path("type").asText("");
    }

    private String findLicense(JsonNode component) {
        JsonNode licenses = component.path("licenses");
        if (!licenses.isArray() || licenses.isEmpty()) {
            return "";
        }

        JsonNode firstLicense = licenses.path(0);
        String expression = firstLicense.path("expression").asText("");
        if (!expression.isBlank()) {
            return expression;
        }

        JsonNode license = firstLicense.path("license");
        String id = license.path("id").asText("");
        if (!id.isBlank()) {
            return id;
        }

        return license.path("name").asText("");
    }

    private String findCveId(JsonNode match) {
        String vulnerabilityId = match.path("vulnerability").path("id").asText("");
        if (vulnerabilityId.startsWith("CVE-")) {
            return vulnerabilityId;
        }

        JsonNode relatedVulnerabilities = match.path("relatedVulnerabilities");
        for (JsonNode related : relatedVulnerabilities) {
            String relatedId = related.path("id").asText("");
            if (relatedId.startsWith("CVE-")) {
                return relatedId;
            }
        }

        return "";
    }

    private Map<String, String> getBestFixVersions(Long fileSeq, Set<String> supportedTypes) {
        List<ScanResult> results = scanResultRepository.findByFileSeq(fileSeq);
        Map<String, String> versions = new HashMap<>();

        for (ScanResult result : results) {
            if (!supportedTypes.contains(result.getPkgType())) {
                continue;
            }

            String pkgName = safeText(result.getPkgName());
            String fixedVer = safeText(result.getFixedVer());
            if (pkgName.isBlank() || fixedVer.isBlank()) {
                continue;
            }

            String currentBest = versions.get(pkgName);
            if (currentBest == null || compareVersions(fixedVer, currentBest) > 0) {
                versions.put(pkgName, fixedVer);
            }
        }

        return versions;
    }

    private int applyMavenFixes(Path sourceDir, Map<String, String> javaFixVersions) throws Exception {
        if (javaFixVersions.isEmpty()) {
            return 0;
        }

        List<Path> pomFiles;
        try (var stream = Files.walk(sourceDir)) {
            pomFiles = stream
                    .filter(Files::isRegularFile)
                    .filter(path -> "pom.xml".equals(path.getFileName().toString()))
                    .toList();
        }

        int changedFiles = 0;
        for (Path pomFile : pomFiles) {
            if (updatePomFile(pomFile, javaFixVersions)) {
                changedFiles++;
            }
        }

        return changedFiles;
    }

    private boolean updatePomFile(Path pomFile, Map<String, String> javaFixVersions) throws Exception {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        factory.setFeature("http://xml.org/sax/features/external-general-entities", false);
        factory.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
        factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
        factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "");
        factory.setNamespaceAware(false);

        Document document = factory.newDocumentBuilder().parse(pomFile.toFile());
        NodeList dependencies = document.getElementsByTagName("dependency");
        boolean changed = false;

        for (int i = 0; i < dependencies.getLength(); i++) {
            if (!(dependencies.item(i) instanceof Element dependency)) {
                continue;
            }

            String artifactId = getChildText(dependency, "artifactId");
            String fixedVersion = javaFixVersions.get(artifactId);
            if (fixedVersion == null || fixedVersion.isBlank()) {
                continue;
            }

            NodeList versions = dependency.getElementsByTagName("version");
            if (versions.getLength() == 0) {
                Element versionElement = document.createElement("version");
                versionElement.setTextContent(fixedVersion);
                dependency.appendChild(versionElement);
            } else {
                versions.item(0).setTextContent(fixedVersion);
            }
            changed = true;
        }

        if (changed) {
            TransformerFactory transformerFactory = TransformerFactory.newInstance();
            transformerFactory.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
            transformerFactory.setAttribute(XMLConstants.ACCESS_EXTERNAL_STYLESHEET, "");
            var transformer = transformerFactory.newTransformer();
            transformer.setOutputProperty(OutputKeys.INDENT, "yes");
            transformer.transform(new DOMSource(document), new StreamResult(pomFile.toFile()));
        }

        return changed;
    }

    private String getChildText(Element parent, String tagName) {
        NodeList children = parent.getElementsByTagName(tagName);
        if (children.getLength() == 0) {
            return "";
        }
        return children.item(0).getTextContent();
    }

    private int applyNpmFixes(Path sourceDir, Map<String, String> npmFixVersions) throws IOException {
        if (npmFixVersions.isEmpty()) {
            return 0;
        }

        List<Path> npmFiles;
        try (var stream = Files.walk(sourceDir)) {
            npmFiles = stream
                    .filter(Files::isRegularFile)
                    .filter(path -> {
                        String fileName = path.getFileName().toString();
                        return "package.json".equals(fileName) || "package-lock.json".equals(fileName);
                    })
                    .toList();
        }

        int changedFiles = 0;
        ObjectMapper mapper = new ObjectMapper();
        for (Path npmFile : npmFiles) {
            JsonNode root = mapper.readTree(npmFile.toFile());
            if (!(root instanceof ObjectNode objectRoot)) {
                continue;
            }

            boolean changed;
            if ("package-lock.json".equals(npmFile.getFileName().toString())) {
                changed = updatePackageLock(objectRoot, npmFixVersions);
            } else {
                changed = updatePackageJson(objectRoot, npmFixVersions);
            }

            if (changed) {
                mapper.writerWithDefaultPrettyPrinter().writeValue(npmFile.toFile(), objectRoot);
                changedFiles++;
            }
        }

        return changedFiles;
    }

    private boolean updatePackageJson(ObjectNode root, Map<String, String> npmFixVersions) {
        boolean changed = false;
        changed = updateDependencyBlock(root, "dependencies", npmFixVersions) || changed;
        changed = updateDependencyBlock(root, "devDependencies", npmFixVersions) || changed;
        changed = updateDependencyBlock(root, "peerDependencies", npmFixVersions) || changed;
        changed = updateDependencyBlock(root, "optionalDependencies", npmFixVersions) || changed;
        return changed;
    }

    private boolean updateDependencyBlock(
            ObjectNode root,
            String fieldName,
            Map<String, String> npmFixVersions
    ) {
        JsonNode block = root.path(fieldName);
        if (!(block instanceof ObjectNode dependencyBlock)) {
            return false;
        }

        boolean changed = false;
        for (Map.Entry<String, String> entry : npmFixVersions.entrySet()) {
            if (dependencyBlock.has(entry.getKey())) {
                dependencyBlock.put(entry.getKey(), entry.getValue());
                changed = true;
            }
        }

        return changed;
    }

    private boolean updatePackageLock(ObjectNode root, Map<String, String> npmFixVersions) {
        boolean changed = false;

        JsonNode rootPackage = root.path("packages").path("");
        if (rootPackage instanceof ObjectNode rootPackageObject) {
            changed = updatePackageJson(rootPackageObject, npmFixVersions) || changed;
        }

        JsonNode packages = root.path("packages");
        if (packages instanceof ObjectNode packagesObject) {
            for (Map.Entry<String, String> entry : npmFixVersions.entrySet()) {
                JsonNode packageNode = packagesObject.path("node_modules/" + entry.getKey());
                if (packageNode instanceof ObjectNode packageObject) {
                    packageObject.put("version", entry.getValue());
                    changed = true;
                }
            }
        }

        JsonNode dependencies = root.path("dependencies");
        if (dependencies instanceof ObjectNode dependenciesObject) {
            for (Map.Entry<String, String> entry : npmFixVersions.entrySet()) {
                JsonNode dependencyNode = dependenciesObject.path(entry.getKey());
                if (dependencyNode instanceof ObjectNode dependencyObject) {
                    dependencyObject.put("version", entry.getValue());
                    changed = true;
                }
            }
        }

        return changed;
    }

    private void zipDirectory(Path sourceDir, Path outputZip) throws IOException {
        try (
                ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(outputZip));
                var stream = Files.walk(sourceDir)
        ) {
            List<Path> paths = stream
                    .sorted(Comparator.comparing(Path::toString))
                    .toList();

            for (Path path : paths) {
                if (path.equals(sourceDir)) {
                    continue;
                }

                String entryName = sourceDir.relativize(path).toString();
                if (Files.isDirectory(path)) {
                    if (!entryName.endsWith("/")) {
                        entryName += "/";
                    }
                    zos.putNextEntry(new ZipEntry(entryName));
                    zos.closeEntry();
                    continue;
                }

                zos.putNextEntry(new ZipEntry(entryName));
                Files.copy(path, zos);
                zos.closeEntry();
            }
        }
    }

    private int compareVersions(String left, String right) {
        String[] leftParts = left.split("\\.");
        String[] rightParts = right.split("\\.");
        int maxLength = Math.max(leftParts.length, rightParts.length);

        for (int i = 0; i < maxLength; i++) {
            int leftNumber = parseVersionPart(i < leftParts.length ? leftParts[i] : "0");
            int rightNumber = parseVersionPart(i < rightParts.length ? rightParts[i] : "0");
            if (leftNumber != rightNumber) {
                return Integer.compare(leftNumber, rightNumber);
            }
        }

        return 0;
    }

    private int parseVersionPart(String value) {
        String digits = value.replaceAll("[^0-9].*$", "");
        if (digits.isBlank()) {
            return 0;
        }
        return Integer.parseInt(digits);
    }

    private boolean isAutoApplicablePackage(String pkgType) {
        return "npm".equals(pkgType)
                || "java".equals(pkgType)
                || "java-archive".equals(pkgType);
    }

    private String getTargetFile(String pkgType) {
        if ("npm".equals(pkgType)) {
            return "package.json";
        }
        if ("java".equals(pkgType) || "java-archive".equals(pkgType)) {
            return "pom.xml 또는 build.gradle";
        }
        if ("python".equals(pkgType)) {
            return "requirements.txt 또는 pyproject.toml";
        }
        if ("go".equals(pkgType) || "go-module".equals(pkgType)) {
            return "go.mod";
        }
        if ("ruby".equals(pkgType) || "gem".equals(pkgType)) {
            return "Gemfile";
        }
        return "수동 확인";
    }

    private String getFixAction(ScanResult result) {
        String pkgName = safeText(result.getPkgName());
        String fixedVer = safeText(result.getFixedVer());
        String pkgType = safeText(result.getPkgType());

        if (fixedVer.isBlank()) {
            return "공식 권고문에서 수정 가능 버전을 확인하세요.";
        }

        if ("npm".equals(pkgType)) {
            return "package.json에서 " + pkgName + " 버전을 " + fixedVer + " 이상으로 올리세요.";
        }
        if ("java".equals(pkgType) || "java-archive".equals(pkgType)) {
            return "pom.xml 또는 build.gradle에서 " + pkgName + " 버전을 " + fixedVer + " 이상으로 올리세요.";
        }
        if ("python".equals(pkgType)) {
            return "requirements.txt 또는 pyproject.toml에서 " + pkgName + " 버전을 " + fixedVer + " 이상으로 올리세요.";
        }
        if ("go".equals(pkgType) || "go-module".equals(pkgType)) {
            return "go.mod에서 " + pkgName + " 버전을 " + fixedVer + " 이상으로 올리세요.";
        }
        if ("ruby".equals(pkgType) || "gem".equals(pkgType)) {
            return "Gemfile에서 " + pkgName + " 버전을 " + fixedVer + " 이상으로 올리세요.";
        }

        return pkgName + "을 " + fixedVer + " 이상으로 업데이트하세요.";
    }

    private String safeText(String value) {
        return value == null ? "" : value;
    }

    private String readProcessOutput(InputStream inputStream) throws IOException {
        return new String(inputStream.readAllBytes());
    }

    // ===== 패키지 모니터링 =====

    @Scheduled(cron = "0 0 9 * * *") // 매일 오전 9시 실행
    public void monitorForNewVulnerabilities() {
        System.out.println("[모니터링] 새 취약점 탐지 시작");
        List<SbomFile> files = sbomFileRepository.findByStatus("DONE");
        for (SbomFile sbomFile : files) {
            try {
                checkAndNotifyIfNewVulns(sbomFile);
            } catch (Exception e) {
                System.err.println("[모니터링 오류] fileSeq=" + sbomFile.getFileSeq() + " " + e.getMessage());
            }
        }
        System.out.println("[모니터링] 완료");
    }

    private void checkAndNotifyIfNewVulns(SbomFile sbomFile) throws Exception {
        String filePath = sbomFile.getFilePath();
        if (filePath == null || !new File(filePath).exists()) {
            System.out.println("[모니터링] 파일 없음, 스킵: fileSeq=" + sbomFile.getFileSeq());
            return;
        }

        String fileNm = sbomFile.getFileNm() == null ? "" : sbomFile.getFileNm().toLowerCase();
        Path tempExtractDir = null;
        Path tempSbomFile = null;
        String grypeTarget;

        try {
            if (fileNm.endsWith(".zip")) {
                tempExtractDir = Files.createTempDirectory("sbom-monitor-");
                unzipSafely(Path.of(filePath), tempExtractDir);
                tempSbomFile = Files.createTempFile("syft-monitor-", ".json");
                runSyft(tempExtractDir, tempSbomFile);
                grypeTarget = tempSbomFile.toString();
            } else {
                grypeTarget = filePath;
            }

            // 기존 vulnId 목록
            Set<String> existingIds = scanResultRepository.findByFileSeq(sbomFile.getFileSeq())
                    .stream()
                    .map(ScanResult::getVulnId)
                    .filter(id -> id != null && !id.isBlank())
                    .collect(Collectors.toSet());

            // Grype 재실행 → 새 취약점만 필터링
            List<ScanResult> newResults = runGrypeForMonitoring(grypeTarget, sbomFile.getFileSeq(), existingIds);

            if (!newResults.isEmpty()) {
                scanResultRepository.saveAll(newResults);
                sendMonitoringAlert(sbomFile, newResults);
                System.out.println("[모니터링] fileSeq=" + sbomFile.getFileSeq() + " 새 취약점 " + newResults.size() + "개");
            }
        } finally {
            if (tempSbomFile != null) Files.deleteIfExists(tempSbomFile);
            if (tempExtractDir != null) {
                try (var stream = Files.walk(tempExtractDir)) {
                    stream.sorted(Comparator.reverseOrder()).forEach(p -> p.toFile().delete());
                }
            }
        }
    }

    private List<ScanResult> runGrypeForMonitoring(String sbomPath, Long fileSeq, Set<String> existingIds) throws Exception {
        ProcessBuilder pb = new ProcessBuilder("/usr/local/bin/grype", "sbom:" + sbomPath, "-o", "json");
        pb.environment().put("GRYPE_DB_CACHE_DIR", resolveGrypeCacheDir());
        pb.redirectErrorStream(true);
        Process process = pb.start();
        String output = readProcessOutput(process.getInputStream());
        process.waitFor();

        ObjectMapper mapper = new ObjectMapper()
                .configure(com.fasterxml.jackson.core.JsonParser.Feature.ALLOW_NUMERIC_LEADING_ZEROS, true);
        JsonNode root = mapper.readTree(output);
        JsonNode matches = root.path("matches");

        List<ScanResult> newResults = new ArrayList<>();
        for (JsonNode match : matches) {
            JsonNode vulnerability = match.path("vulnerability");
            String vulnId = vulnerability.path("id").asText("");
            if (existingIds.contains(vulnId)) continue; // 이미 알고 있는 취약점

            ScanResult result = new ScanResult();
            result.setFileSeq(fileSeq);
            result.setVulnId(vulnId);
            result.setCveId(findCveId(match));
            result.setSource(vulnerability.path("dataSource").asText(""));
            result.setPkgName(match.path("artifact").path("name").asText());
            result.setPkgType(match.path("artifact").path("type").asText(""));
            result.setPkgVersion(match.path("artifact").path("version").asText());
            result.setSeverity(vulnerability.path("severity").asText());
            result.setFixedVer(vulnerability.path("fix").path("versions").path(0).asText(""));
            newResults.add(result);
        }
        return newResults;
    }

    private void sendMonitoringAlert(SbomFile sbomFile, List<ScanResult> newResults) {
        Member member = memberRepository.findByMembSeq(sbomFile.getMembSeq()).orElse(null);
        if (member == null || member.getMembEmail() == null) return;

        long critical = newResults.stream().filter(r -> "Critical".equalsIgnoreCase(r.getSeverity())).count();
        long high = newResults.stream().filter(r -> "High".equalsIgnoreCase(r.getSeverity())).count();
        long medium = newResults.stream().filter(r -> "Medium".equalsIgnoreCase(r.getSeverity())).count();

        StringBuilder body = new StringBuilder();
        body.append("안녕하세요 ").append(member.getMembNm()).append("님,\n\n");
        body.append("파일 '").append(sbomFile.getFileNm()).append("'에서\n");
        body.append("새로운 취약점 ").append(newResults.size()).append("개가 발견되었습니다.\n\n");
        if (critical > 0) body.append("  - CRITICAL: ").append(critical).append("개\n");
        if (high > 0)     body.append("  - HIGH:     ").append(high).append("개\n");
        if (medium > 0)   body.append("  - MEDIUM:   ").append(medium).append("개\n");
        body.append("\n대시보드에서 전체 결과를 확인하세요:\n");
        body.append("https://zerocheck-sbom.store\n\n");
        body.append("ZeroCheck SBOM 팀 드림");

        try {
            SimpleMailMessage message = new SimpleMailMessage();
            message.setTo(member.getMembEmail());
            message.setSubject("[ZeroCheck SBOM] 새로운 취약점 발견 - " + sbomFile.getFileNm());
            message.setText(body.toString());
            mailSender.send(message);
        } catch (Exception e) {
            System.err.println("[모니터링 이메일 실패] " + e.getMessage());
        }
    }
}
