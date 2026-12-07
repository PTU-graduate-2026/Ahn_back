package com.safelink.backend.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.safelink.backend.Repository.ScanResultRepository;
import com.safelink.backend.dto.ApiResponse;
import com.safelink.backend.dto.FixedPackageInfo;
import com.safelink.backend.dto.GithubRepoDto;
import com.safelink.backend.entity.SbomFile;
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

        // 1) 소유권 확인 + fix 대상 계산 (ZIP 다운로드와 완전히 동일한 계산 로직 재사용)
        SbomFile sbomFile = sbomFileService.requireOwnedFile(fileSeq, membSeq);

        // GitHub 저장소에서 가져온 분석이면 PR 대상은 항상 그 저장소로 고정한다.
        // (다른 프로젝트의 수정안이 엉뚱한 저장소에 들어가 버전을 덮어쓰는 사고 방지)
        boolean fromGithub = "GITHUB".equals(sbomFile.getSourceType()) && sbomFile.getRepoFullName() != null;
        if (fromGithub) {
            if (repoFullName != null && !repoFullName.isBlank()
                    && !repoFullName.equalsIgnoreCase(sbomFile.getRepoFullName())) {
                throw new GithubApiException("이 분석은 " + sbomFile.getRepoFullName()
                        + " 저장소에서 가져온 것이라 다른 저장소에는 PR을 만들 수 없습니다.");
            }
            repoFullName = sbomFile.getRepoFullName();
        }
        if (repoFullName == null || repoFullName.isBlank()) {
            throw new GithubApiException("저장소를 선택해주세요.");
        }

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
        String baseBranch = fromGithub && sbomFile.getRepoBranch() != null
                ? sbomFile.getRepoBranch()
                : repo.getDefaultBranch();

        // 2.5) 업로드 ZIP 안의 경로를 저장소 경로에 맞춘다.
        // GitHub "Download ZIP"처럼 최상위 폴더(예: repo-main/)가 한 겹 더 있는 ZIP이면
        // ZIP 기준 경로(repo-main/package.json)가 저장소엔 없으므로, 공통 최상위 폴더를 벗겨가며 맞춰본다.
        candidatePaths = alignPathsToRepo(token, repoFullName, baseBranch, candidatePaths);

        // 3) 기본 브랜치 최신 커밋 기준으로 새 브랜치 생성
        String baseSha = githubClient.getBranchHeadSha(token, repoFullName, baseBranch);

        // 분석한 뒤에 저장소에 새 커밋이 올라왔으면, 지금 저장소 내용과 분석 결과가 다를 수 있다.
        // 이 상태로 PR을 만들면 이미 바뀐 버전을 다시 덮어쓸 수 있으므로 "다시 분석"을 먼저 하게 한다.
        if (fromGithub && sbomFile.getRepoCommitSha() != null && !sbomFile.getRepoCommitSha().equals(baseSha)) {
            throw new GithubApiException("분석한 이후 저장소에 새 커밋이 있습니다. '다시 분석'을 한 뒤 PR을 만들어주세요.");
        }
        String newBranch = "zcs-fix/" + fileSeq + "-" + System.currentTimeMillis();
        githubClient.createBranch(token, repoFullName, newBranch, baseSha);

        try {
            List<GithubClient.PendingFileChange> pendingChanges = new ArrayList<>();
            Set<String> overrideAppliedPackages = new LinkedHashSet<>();

            String detectedJavaVersion = null;
            if (!npmFixVersions.isEmpty()) {
                overrideAppliedPackages.addAll(
                        patchNpmFiles(token, repoFullName, newBranch, candidatePaths, npmFixVersions, pendingChanges)
                );
            }
            if (!javaFixVersions.isEmpty()) {
                detectedJavaVersion = patchPomFiles(
                        token, repoFullName, newBranch, candidatePaths, javaFixVersions, pendingChanges);
            }

            if (pendingChanges.isEmpty()) {
                throw new GithubApiException("선택한 저장소에서 자동 수정 가능한 파일을 찾지 못했습니다.");
            }

            // 3.5) 이 저장소에 PR을 검증해줄 CI가 이미 있는지 확인.
            // CI가 없다면, 우리가 직접 검증용 워크플로우를 PR에 같이 커밋해서
            // "버전 숫자만 바꾸고 끝"이 아니라 실제 install/build가 되는지 - 그것도 이 프로젝트가
            // 실제로 쓰는 런타임 버전(Java 17 등) 기준으로 - GitHub Actions가 확인하게 한다.
            // (이 검증은 우리 서버가 아니라 그 저장소 소유자의 GitHub Actions 환경에서 실행된다.)
            List<String> addedVerifyWorkflows = new ArrayList<>();
            if (!hasPullRequestCi(token, repoFullName, baseBranch)) {
                boolean hasPomChange = pendingChanges.stream()
                        .anyMatch(c -> c.getPath().equals("pom.xml") || c.getPath().endsWith("/pom.xml"));

                if (!npmFixVersions.isEmpty()) {
                    pendingChanges.add(new GithubClient.PendingFileChange(
                            ".github/workflows/zcs-verify-npm.yml", buildNpmVerifyWorkflowYaml(baseBranch)));
                    addedVerifyWorkflows.add("zcs-verify-npm.yml (npm install + build 확인)");
                }
                if (hasPomChange) {
                    String javaVersion = detectedJavaVersion != null ? detectedJavaVersion : "17";
                    pendingChanges.add(new GithubClient.PendingFileChange(
                            ".github/workflows/zcs-verify-java.yml", buildJavaVerifyWorkflowYaml(baseBranch, javaVersion)));
                    addedVerifyWorkflows.add("zcs-verify-java.yml (Java " + javaVersion + " 기준 컴파일 확인)");
                }
            }

            // 4) 변경 파일들을 커밋 1개로 묶어서 반영
            List<FixedPackageInfo> fixedPackages = summarizeFixedPackages(
                    fileSeq, npmFixVersions, javaFixVersions, overrideAppliedPackages);
            String commitMessage = buildCommitMessage(fixedPackages);
            githubClient.commitFiles(token, repoFullName, newBranch, baseSha, commitMessage, pendingChanges);

            // 5) PR 생성
            String title = buildPrTitle(fixedPackages);
            String body = buildPrBody(fixedPackages, addedVerifyWorkflows);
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

    // candidatePaths 중 하나라도 저장소에 그대로 있으면 원래 경로를 쓰고,
    // 없으면 모든 경로가 공유하는 최상위 폴더를 한 단계씩 벗겨서 저장소에 있는 경로를 찾는다.
    // 끝까지 못 찾으면 원래 경로를 돌려준다 (이후 "자동 수정 가능한 파일을 찾지 못했습니다"로 처리됨).
    private List<String> alignPathsToRepo(
            String token, String repoFullName, String ref, List<String> candidatePaths) {
        List<String> current = candidatePaths;
        while (!current.isEmpty()) {
            if (anyPathExists(token, repoFullName, ref, current)) {
                return current;
            }
            String firstSegment = commonFirstSegment(current);
            if (firstSegment == null) {
                break;
            }
            int prefixLength = firstSegment.length() + 1;
            current = current.stream().map(p -> p.substring(prefixLength)).toList();
        }
        return candidatePaths;
    }

    private boolean anyPathExists(String token, String repoFullName, String ref, List<String> paths) {
        for (String path : paths) {
            if (githubClient.getFileContentOrNull(token, repoFullName, path, ref) != null) {
                return true;
            }
        }
        return false;
    }

    // 모든 경로가 같은 최상위 폴더 아래에 있으면 그 폴더 이름, 아니면 null
    private String commonFirstSegment(List<String> paths) {
        String first = null;
        for (String path : paths) {
            int slash = path.indexOf('/');
            if (slash <= 0) {
                return null;
            }
            String segment = path.substring(0, slash);
            if (first == null) {
                first = segment;
            } else if (!first.equals(segment)) {
                return null;
            }
        }
        return first;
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

    // pom.xml들을 패치하고, 그중 첫 번째로 찾은 pom.xml에서 이 프로젝트가 실제로 쓰는
    // Java 버전을 추출해서 돌려준다 (검증 워크플로우가 "맞는 JDK"로 컴파일해보도록 하기 위함).
    // 못 찾으면 null - 호출자가 기본값(17)을 쓴다.
    private String patchPomFiles(
            String token, String repoFullName, String branch,
            List<String> candidatePaths, Map<String, String> javaFixVersions,
            List<GithubClient.PendingFileChange> pendingChanges
    ) {
        String detectedJavaVersion = null;
        for (String path : candidatePaths) {
            if (!(path.equals("pom.xml") || path.endsWith("/pom.xml"))) {
                continue;
            }
            GithubClient.FileContent content = githubClient.getFileContentOrNull(token, repoFullName, path, branch);
            if (content == null) {
                continue;
            }
            if (detectedJavaVersion == null) {
                detectedJavaVersion = extractJavaVersion(content.getDecodedContent());
            }
            dependencyFixPatcher.patchPomXml(content.getDecodedContent(), javaFixVersions)
                    .ifPresent(newXml -> pendingChanges.add(new GithubClient.PendingFileChange(path, newXml)));
        }
        return detectedJavaVersion;
    }

    // pom.xml의 <maven.compiler.release>, <maven.compiler.target/source>, <java.version> 중
    // 먼저 발견되는 것으로 이 프로젝트의 Java 버전을 추정한다. "1.8" 같은 옛 표기는 "8"로 정규화.
    private String extractJavaVersion(String pomXml) {
        String[] patterns = {
                "<maven\\.compiler\\.release>\\s*([0-9.]+)\\s*</maven\\.compiler\\.release>",
                "<maven\\.compiler\\.target>\\s*([0-9.]+)\\s*</maven\\.compiler\\.target>",
                "<maven\\.compiler\\.source>\\s*([0-9.]+)\\s*</maven\\.compiler\\.source>",
                "<java\\.version>\\s*([0-9.]+)\\s*</java\\.version>"
        };
        for (String pattern : patterns) {
            java.util.regex.Matcher matcher = java.util.regex.Pattern.compile(pattern).matcher(pomXml);
            if (matcher.find()) {
                String version = matcher.group(1);
                return version.startsWith("1.") ? version.substring(2) : version;
            }
        }
        return null;
    }

    // 이 저장소(base 브랜치)에 이미 pull_request 트리거를 가진 워크플로우가 있는지 확인.
    // .github/workflows 디렉터리가 없거나(404) 비어있으면 CI 없음으로 간주.
    // yml 내용까지 완전히 파싱하진 않고, "pull_request" 문자열이 트리거 섹션에 있는지 정도의
    // 느슨한 검사만 한다 - 오탐(이미 CI 있는데 없다고 판단)보다 과탐(CI 없는데 하나 더 추가)이
    // 안전한 방향이라 완벽할 필요는 없다.
    private boolean hasPullRequestCi(String token, String repoFullName, String baseBranch) {
        List<String> workflowFiles;
        try {
            workflowFiles = githubClient.listDirectoryNamesOrEmpty(
                    token, repoFullName, ".github/workflows", baseBranch);
        } catch (GithubApiException e) {
            // 목록 조회 자체가 실패하면(권한 등) 있는지 없는지 알 수 없으니, 안전하게 "이미 있다"고
            // 간주해서 우리가 워크플로우를 추가하지 않는다 (섣불리 남의 저장소에 파일을 더 얹지 않기 위함).
            return true;
        }

        for (String fileName : workflowFiles) {
            if (!fileName.endsWith(".yml") && !fileName.endsWith(".yaml")) {
                continue;
            }
            GithubClient.FileContent content = githubClient.getFileContentOrNull(
                    token, repoFullName, ".github/workflows/" + fileName, baseBranch);
            if (content == null) {
                continue;
            }
            String normalized = content.getDecodedContent().replaceAll("\\s+", " ");
            if (normalized.contains("pull_request")) {
                return true;
            }
        }
        return false;
    }

    // ZeroCheck SBOM이 이 저장소에 추가하는 최소 검증 워크플로우 (npm).
    // npm install이 실제로 되는지, build 스크립트가 있다면 그것까지 통과하는지 GitHub Actions
    // (그 저장소 소유자의 인프라) 위에서 확인한다 - 우리 서버에서 남의 코드를 실행하지 않기 위함.
    private String buildNpmVerifyWorkflowYaml(String baseBranch) {
        return "name: ZCS 자동 검증 (npm)\n" +
                "\n" +
                "# ZeroCheck SBOM이 이 PR을 열면서 자동으로 추가한 워크플로우입니다.\n" +
                "# 이 저장소에 기존 CI가 없어서, 버전을 올린 의존성이 실제로 설치/빌드되는지 확인합니다.\n" +
                "on:\n" +
                "  pull_request:\n" +
                "    branches:\n" +
                "      - \"" + baseBranch + "\"\n" +
                "\n" +
                "jobs:\n" +
                "  zcs-verify-npm:\n" +
                "    runs-on: ubuntu-latest\n" +
                "    steps:\n" +
                "      - uses: actions/checkout@v4\n" +
                "      - uses: actions/setup-node@v4\n" +
                "        with:\n" +
                "          node-version: 20\n" +
                "      - name: 의존성 설치 확인\n" +
                "        run: npm install\n" +
                "      - name: 빌드 확인 (build 스크립트가 있는 경우만 실행)\n" +
                "        run: npm run build --if-present\n";
    }

    // ZeroCheck SBOM이 이 저장소에 추가하는 최소 검증 워크플로우 (Java/Maven).
    // 이 프로젝트가 실제로 쓰는 Java 버전(pom.xml에서 추출, 못 찾으면 17)으로 설정한 뒤
    // `mvn compile`을 돌려서, 올린 의존성 버전이 그 Java 버전과 호환되는지 확인한다.
    // (예: 프로젝트가 Java 17인데 새 버전이 Java 21 클래스 파일을 요구하면 여기서 컴파일 에러로 잡힘.)
    private String buildJavaVerifyWorkflowYaml(String baseBranch, String javaVersion) {
        return "name: ZCS 자동 검증 (Java)\n" +
                "\n" +
                "# ZeroCheck SBOM이 이 PR을 열면서 자동으로 추가한 워크플로우입니다.\n" +
                "# pom.xml에서 올린 의존성 버전이 이 프로젝트의 Java " + javaVersion + " 환경에서 실제로 컴파일되는지 확인합니다.\n" +
                "on:\n" +
                "  pull_request:\n" +
                "    branches:\n" +
                "      - \"" + baseBranch + "\"\n" +
                "\n" +
                "jobs:\n" +
                "  zcs-verify-java:\n" +
                "    runs-on: ubuntu-latest\n" +
                "    steps:\n" +
                "      - uses: actions/checkout@v4\n" +
                "      - uses: actions/setup-java@v4\n" +
                "        with:\n" +
                "          distribution: temurin\n" +
                "          java-version: \"" + javaVersion + "\"\n" +
                "      - name: 의존성 해결 + 컴파일 확인 (Java " + javaVersion + ")\n" +
                "        run: mvn -B compile\n";
    }

    // PR 제목/본문에 쓸 "실제로 고친 패키지" 요약. ScanResult에서 CVE/심각도를 붙인다.
    private List<FixedPackageInfo> summarizeFixedPackages(
            Long fileSeq, Map<String, String> npmFixVersions, Map<String, String> javaFixVersions,
            Set<String> overrideAppliedPackages
    ) {
        Map<String, String> allFixes = new LinkedHashMap<>();
        allFixes.putAll(npmFixVersions);
        allFixes.putAll(javaFixVersions);

        List<ScanResult> results = ScanResultDedup.dedupe(scanResultRepository.findByFileSeq(fileSeq));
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
        boolean hasMajorBump = fixedPackages.stream()
                .anyMatch(p -> isMajorVersionBump(p.getCurrentVersion(), p.getTargetVersion()));
        String prefix = hasMajorBump ? "[Major 버전 변경 포함] " : "";

        if (critical == 0 && high == 0) {
            return prefix + "ZCS 자동 보안 수정: 취약점 " + fixedPackages.size() + "건";
        }
        return prefix + "ZCS 자동 보안 수정: Critical " + critical + "건, High " + high + "건 외";
    }

    private String buildPrBody(List<FixedPackageInfo> fixedPackages, List<String> addedVerifyWorkflows) {
        boolean hasMajorBump = fixedPackages.stream()
                .anyMatch(p -> isMajorVersionBump(p.getCurrentVersion(), p.getTargetVersion()));

        StringBuilder body = new StringBuilder();
        if (!addedVerifyWorkflows.isEmpty()) {
            body.append("> ✅ **이 PR에는 자동 빌드 검증 워크플로우가 함께 포함되어 있습니다.**\n");
            body.append("> 이 저장소에 기존 CI가 없어서, 올린 의존성 버전이 실제로 이 프로젝트에서 설치/컴파일되는지 ")
                    .append("확인하는 워크플로우를 추가했습니다:\n");
            for (String workflow : addedVerifyWorkflows) {
                body.append("> - `").append(workflow).append("`\n");
            }
            body.append("> 이 PR 하단의 체크(check) 결과가 모두 ✅인지 확인한 뒤 머지하세요. ")
                    .append("(이 검증은 GitHub의 인프라에서 실행되며, ZeroCheck SBOM 서버와는 무관합니다.)\n\n");
        } else {
            body.append("> ⚠️ **이 PR의 실제 설치/빌드 통과 여부는 이 저장소의 기존 CI 결과로 확인하세요.**\n");
            body.append("> ZeroCheck SBOM은 취약점 DB가 알려주는 수정 버전으로 `package.json`/`package-lock.json`/`pom.xml`의 ")
                    .append("버전 숫자만 변경했습니다. 이 저장소엔 이미 CI가 설정되어 있으니, 이 PR에 대한 체크 결과가 ")
                    .append("통과했는지 확인한 뒤 머지하세요.\n\n");
        }

        if (hasMajorBump) {
            body.append("> 🚨 **Major 버전 변경이 포함되어 있습니다.** ")
                    .append("Major 버전 업그레이드는 API/동작 방식이 바뀌어 애플리케이션이 깨질 가능성이 특히 높습니다. ")
                    .append("아래 표에서 `⚠️ Major` 표시된 패키지는 더 꼼꼼히 확인해주세요.\n\n");
        }

        body.append("ZeroCheck SBOM이 자동으로 수정한 취약 패키지 목록입니다.\n\n");
        body.append("| 패키지 | 현재 버전 | 수정 버전 | 심각도 | 취약점 | 비고 |\n");
        body.append("|---|---|---|---|---|---|\n");
        for (FixedPackageInfo info : fixedPackages) {
            boolean majorBump = isMajorVersionBump(info.getCurrentVersion(), info.getTargetVersion());
            List<String> notes = new ArrayList<>();
            if (majorBump) {
                notes.add("⚠️ Major 버전 변경");
            }
            if (info.isViaOverride()) {
                notes.add("전이 의존성 → `overrides`로 강제 고정");
            }
            body.append("| ").append(info.getPkgName())
                    .append(" | ").append(nullToDash(info.getCurrentVersion()))
                    .append(" | ").append(nullToDash(info.getTargetVersion()))
                    .append(" | ").append(nullToDash(info.getSeverity()))
                    .append(" | ").append(nullToDash(info.getVulnId()))
                    .append(" | ").append(notes.isEmpty() ? "" : String.join(", ", notes))
                    .append(" |\n");
        }
        body.append("\n---\n");
        body.append("`overrides`로 고정된 패키지가 있다면, 이 PR을 받은 뒤 `npm install`을 한 번 실행해서 ")
                .append("`package-lock.json`을 재생성해주세요.\n\n");
        body.append("ZeroCheck SBOM에서 자동 생성된 PR입니다.");
        return body.toString();
    }

    // 현재 버전과 수정 버전의 첫 번째 숫자(major)가 다르면 major 버전 변경으로 간주.
    // 버전 문자열을 파싱할 수 없는 경우(비표준 포맷 등)는 안전하게 "major 변경 아님"으로 취급.
    private boolean isMajorVersionBump(String currentVersion, String targetVersion) {
        Integer currentMajor = parseMajorVersion(currentVersion);
        Integer targetMajor = parseMajorVersion(targetVersion);
        if (currentMajor == null || targetMajor == null) {
            return false;
        }
        return !currentMajor.equals(targetMajor);
    }

    private Integer parseMajorVersion(String version) {
        if (version == null || version.isBlank() || "-".equals(version)) {
            return null;
        }
        String firstSegment = version.split("\\.")[0];
        String digits = firstSegment.replaceAll("[^0-9].*$", "");
        if (digits.isBlank()) {
            return null;
        }
        try {
            return Integer.parseInt(digits);
        } catch (NumberFormatException e) {
            return null;
        }
    }

    private String nullToDash(String value) {
        return (value == null || value.isBlank()) ? "-" : value;
    }
}
