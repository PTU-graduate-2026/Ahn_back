package com.safelink.backend.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.safelink.backend.Repository.ScanResultRepository;
import com.safelink.backend.dto.ApiResponse;
import com.safelink.backend.dto.FixedPackageInfo;
import com.safelink.backend.dto.GithubRepoDto;
import com.safelink.backend.entity.ScanResult;
import com.safelink.backend.exception.GithubApiException;
import com.safelink.backend.service.fix.DependencyFixPatcher;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

// "수정된 ZIP 다운로드"가 계산해둔 자동 수정 대상(패키지/버전/파일)을 그대로 재사용해서,
// 실제로는 zip이 아니라 GitHub 저장소에 브랜치+커밋+PR로 반영하는 서비스.
// 여기서 받는 GitHub PAT는 이 메서드 호출 동안에만 쓰이고 어디에도 저장하지 않는다.
@Service
public class GithubPrService {

    @Autowired
    private SbomFileService sbomFileService;

    @Autowired
    private ScanResultRepository scanResultRepository;

    @Autowired
    private DependencyFixPatcher dependencyFixPatcher;

    @Autowired
    private GithubClient githubClient;

    private final ObjectMapper mapper = new ObjectMapper();

    public ApiResponse listRepos(String token) {
        requireToken(token);
        List<GithubRepoDto> repos = githubClient.listRepos(token);
        return new ApiResponse(true, "저장소 목록 조회 성공", Map.of("repos", repos));
    }

    public ApiResponse createPr(Long fileSeq, Long membSeq, String token, String repoFullName) {
        requireToken(token);
        if (repoFullName == null || repoFullName.isBlank()) {
            throw new GithubApiException("저장소를 선택해주세요.");
        }

        // 1) 소유권 확인 + fix 대상 계산 (ZIP 다운로드와 완전히 동일한 계산 로직 재사용)
        sbomFileService.requireOwnedFile(fileSeq, membSeq);
        Map<String, String> npmFixVersions = sbomFileService.getBestFixVersions(fileSeq, Set.of("npm"));
        Map<String, String> javaFixVersions = sbomFileService.getBestFixVersions(fileSeq, Set.of("java", "java-archive"));
        if (npmFixVersions.isEmpty() && javaFixVersions.isEmpty()) {
            throw new GithubApiException("자동 수정 가능한 취약점이 없습니다.");
        }
        List<String> candidatePaths = sbomFileService.listAutoFixTargetRelativePaths(fileSeq, membSeq);

        // 2) 저장소 확인 + push 권한 확인
        GithubRepoDto repo = githubClient.getRepo(token, repoFullName);
        if (!repo.isCanPush()) {
            throw new GithubApiException("이 저장소에 push 권한이 없는 토큰입니다.");
        }
        String baseBranch = repo.getDefaultBranch();

        // 3) 기본 브랜치 최신 커밋 기준으로 새 브랜치 생성
        String baseSha = githubClient.getBranchHeadSha(token, repoFullName, baseBranch);
        String newBranch = "zcs-fix/" + fileSeq + "-" + System.currentTimeMillis();
        githubClient.createBranch(token, repoFullName, newBranch, baseSha);

        try {
            List<GithubClient.PendingFileChange> pendingChanges = new ArrayList<>();
            Set<String> overrideAppliedPackages = new LinkedHashSet<>();

            if (!npmFixVersions.isEmpty()) {
                overrideAppliedPackages.addAll(
                        patchNpmFiles(token, repoFullName, newBranch, candidatePaths, npmFixVersions, pendingChanges)
                );
            }
            if (!javaFixVersions.isEmpty()) {
                patchPomFiles(token, repoFullName, newBranch, candidatePaths, javaFixVersions, pendingChanges);
            }

            if (pendingChanges.isEmpty()) {
                throw new GithubApiException("선택한 저장소에서 자동 수정 가능한 파일을 찾지 못했습니다.");
            }

            // 4) 변경 파일들을 커밋 1개로 묶어서 반영
            List<FixedPackageInfo> fixedPackages = summarizeFixedPackages(
                    fileSeq, npmFixVersions, javaFixVersions, overrideAppliedPackages);
            String commitMessage = buildCommitMessage(fixedPackages);
            githubClient.commitFiles(token, repoFullName, newBranch, baseSha, commitMessage, pendingChanges);

            // 5) PR 생성
            String title = buildPrTitle(fixedPackages);
            String body = buildPrBody(fixedPackages);
            GithubClient.PullRequestResult pr =
                    githubClient.createPullRequest(token, repoFullName, title, body, newBranch, baseBranch);

            Map<String, Object> data = new LinkedHashMap<>();
            data.put("prUrl", pr.getHtmlUrl());
            data.put("prNumber", pr.getNumber());
            data.put("branch", newBranch);
            data.put("fixedPackages", fixedPackages);
            return new ApiResponse(true, "PR 생성 성공", data);

        } catch (GithubApiException e) {
            githubClient.deleteBranchQuietly(token, repoFullName, newBranch);
            throw e;
        } catch (Exception e) {
            githubClient.deleteBranchQuietly(token, repoFullName, newBranch);
            throw new GithubApiException("PR 생성 중 오류가 발생했습니다: " + e.getMessage());
        }
    }

    private void requireToken(String token) {
        if (token == null || token.isBlank()) {
            throw new GithubApiException("GitHub 토큰이 필요합니다.");
        }
    }

    // package.json(직접 의존성 버전 + overrides) / package-lock.json(직접 의존성만) 패치.
    // 반환값: 이번에 overrides로 강제 고정된 패키지명 집합 (PR 요약용).
    private Set<String> patchNpmFiles(
            String token, String repoFullName, String branch,
            List<String> candidatePaths, Map<String, String> npmFixVersions,
            List<GithubClient.PendingFileChange> pendingChanges
    ) throws Exception {
        List<String> packageJsonPaths = candidatePaths.stream()
                .filter(p -> p.equals("package.json") || p.endsWith("/package.json"))
                .sorted(Comparator.comparingInt(p -> p.split("/").length))
                .toList();

        // 1) 실제로 존재하는 package.json들을 먼저 받아와서, 직접 의존성 이름을 모은다.
        Map<String, JsonNode> fetchedPackageJsons = new LinkedHashMap<>();
        Set<String> directDepNames = new HashSet<>();
        for (String path : packageJsonPaths) {
            GithubClient.FileContent content = githubClient.getFileContentOrNull(token, repoFullName, path, branch);
            if (content == null) {
                continue; // 이 저장소엔 없는 경로 - 스킵
            }
            JsonNode root = mapper.readTree(content.getDecodedContent());
            fetchedPackageJsons.put(path, root);
            if (root instanceof ObjectNode obj) {
                directDepNames.addAll(dependencyFixPatcher.collectDeclaredDependencyNames(obj));
            }
        }

        // 2) 직접 의존성 vs 전이(숨은) 의존성 분리 (ZIP 다운로드와 동일 원리)
        Map<String, String> directFixes = new LinkedHashMap<>();
        Map<String, String> overrideFixes = new LinkedHashMap<>();
        for (Map.Entry<String, String> entry : npmFixVersions.entrySet()) {
            if (directDepNames.contains(entry.getKey())) {
                directFixes.put(entry.getKey(), entry.getValue());
            } else {
                overrideFixes.put(entry.getKey(), entry.getValue());
            }
        }
        String overridesTargetPath = packageJsonPaths.isEmpty() ? null : packageJsonPaths.get(0);

        // 3) package.json 반영
        for (Map.Entry<String, JsonNode> entry : fetchedPackageJsons.entrySet()) {
            String path = entry.getKey();
            if (!(entry.getValue() instanceof ObjectNode obj)) {
                continue;
            }
            boolean changed = dependencyFixPatcher.updateDeclaredDependencyVersions(obj, directFixes);
            if (path.equals(overridesTargetPath)) {
                changed = dependencyFixPatcher.addOverrides(obj, overrideFixes) || changed;
            }
            if (changed) {
                pendingChanges.add(new GithubClient.PendingFileChange(
                        path, mapper.writerWithDefaultPrettyPrinter().writeValueAsString(obj)));
            }
        }

        // 4) package-lock.json 반영 (직접 의존성만 - lockfile의 전이 의존성은 npm install로 재생성해야 함)
        for (String path : candidatePaths) {
            if (!(path.equals("package-lock.json") || path.endsWith("/package-lock.json"))) {
                continue;
            }
            GithubClient.FileContent content = githubClient.getFileContentOrNull(token, repoFullName, path, branch);
            if (content == null) {
                continue;
            }
            JsonNode root = mapper.readTree(content.getDecodedContent());
            if (!(root instanceof ObjectNode obj)) {
                continue;
            }
            if (dependencyFixPatcher.updatePackageLockDirect(obj, directFixes)) {
                pendingChanges.add(new GithubClient.PendingFileChange(
                        path, mapper.writerWithDefaultPrettyPrinter().writeValueAsString(obj)));
            }
        }

        return overrideFixes.keySet();
    }

    private void patchPomFiles(
            String token, String repoFullName, String branch,
            List<String> candidatePaths, Map<String, String> javaFixVersions,
            List<GithubClient.PendingFileChange> pendingChanges
    ) {
        for (String path : candidatePaths) {
            if (!(path.equals("pom.xml") || path.endsWith("/pom.xml"))) {
                continue;
            }
            GithubClient.FileContent content = githubClient.getFileContentOrNull(token, repoFullName, path, branch);
            if (content == null) {
                continue;
            }
            dependencyFixPatcher.patchPomXml(content.getDecodedContent(), javaFixVersions)
                    .ifPresent(newXml -> pendingChanges.add(new GithubClient.PendingFileChange(path, newXml)));
        }
    }

    // PR 제목/본문에 쓸 "실제로 고친 패키지" 요약. ScanResult에서 CVE/심각도를 붙인다.
    private List<FixedPackageInfo> summarizeFixedPackages(
            Long fileSeq, Map<String, String> npmFixVersions, Map<String, String> javaFixVersions,
            Set<String> overrideAppliedPackages
    ) {
        Map<String, String> allFixes = new LinkedHashMap<>();
        allFixes.putAll(npmFixVersions);
        allFixes.putAll(javaFixVersions);

        List<ScanResult> results = scanResultRepository.findByFileSeq(fileSeq);
        Map<String, ScanResult> bestMatchByPkg = new LinkedHashMap<>();
        for (ScanResult result : results) {
            String fixed = allFixes.get(result.getPkgName());
            if (fixed == null || !fixed.equals(result.getFixedVer())) {
                continue;
            }
            bestMatchByPkg.putIfAbsent(result.getPkgName(), result);
        }

        List<FixedPackageInfo> summaries = new ArrayList<>();
        for (Map.Entry<String, String> entry : allFixes.entrySet()) {
            ScanResult match = bestMatchByPkg.get(entry.getKey());
            String pkgType = match != null ? match.getPkgType() : (npmFixVersions.containsKey(entry.getKey()) ? "npm" : "java");
            String currentVersion = match != null ? match.getPkgVersion() : "-";
            String severity = match != null ? match.getSeverity() : "Unknown";
            String vulnId = match != null
                    ? (match.getCveId() != null && !match.getCveId().isBlank() ? match.getCveId() : match.getVulnId())
                    : "-";

            summaries.add(new FixedPackageInfo(
                    entry.getKey(), pkgType, currentVersion, entry.getValue(),
                    severity, vulnId, overrideAppliedPackages.contains(entry.getKey())
            ));
        }
        return summaries;
    }

    private String buildCommitMessage(List<FixedPackageInfo> fixedPackages) {
        return "fix: ZCS 자동 보안 수정 (" + fixedPackages.size() + "개 패키지)";
    }

    private String buildPrTitle(List<FixedPackageInfo> fixedPackages) {
        long critical = fixedPackages.stream().filter(p -> "Critical".equalsIgnoreCase(p.getSeverity())).count();
        long high = fixedPackages.stream().filter(p -> "High".equalsIgnoreCase(p.getSeverity())).count();

        if (critical == 0 && high == 0) {
            return "ZCS 자동 보안 수정: 취약점 " + fixedPackages.size() + "건";
        }
        return "ZCS 자동 보안 수정: Critical " + critical + "건, High " + high + "건 외";
    }

    private String buildPrBody(List<FixedPackageInfo> fixedPackages) {
        StringBuilder body = new StringBuilder();
        body.append("ZeroCheck SBOM이 자동으로 수정한 취약 패키지 목록입니다.\n\n");
        body.append("| 패키지 | 현재 버전 | 수정 버전 | 심각도 | 취약점 | 비고 |\n");
        body.append("|---|---|---|---|---|---|\n");
        for (FixedPackageInfo info : fixedPackages) {
            body.append("| ").append(info.getPkgName())
                    .append(" | ").append(nullToDash(info.getCurrentVersion()))
                    .append(" | ").append(nullToDash(info.getTargetVersion()))
                    .append(" | ").append(nullToDash(info.getSeverity()))
                    .append(" | ").append(nullToDash(info.getVulnId()))
                    .append(" | ").append(info.isViaOverride() ? "전이 의존성 → `overrides`로 강제 고정" : "")
                    .append(" |\n");
        }
        body.append("\n---\n");
        body.append("`overrides`로 고정된 패키지가 있다면, 이 PR을 받은 뒤 `npm install`을 한 번 실행해서 ")
                .append("`package-lock.json`을 재생성해주세요.\n\n");
        body.append("ZeroCheck SBOM에서 자동 생성된 PR입니다.");
        return body.toString();
    }

    private String nullToDash(String value) {
        return (value == null || value.isBlank()) ? "-" : value;
    }
}
