package com.safelink.backend.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.safelink.backend.dto.ApiResponse;
import com.safelink.backend.exception.FileAccessDeniedException;
import com.safelink.backend.exception.FixZipException;
import com.safelink.backend.entity.SbomComponent;
import com.safelink.backend.entity.SbomFile;
import com.safelink.backend.entity.ScanResult;
import com.safelink.backend.Repository.MemberRepository;
import com.safelink.backend.Repository.SbomComponentRepository;
import com.safelink.backend.Repository.SbomFileRepository;
import com.safelink.backend.Repository.ScanResultRepository;
import com.safelink.backend.entity.Member;
import com.safelink.backend.service.fix.DependencyFixPatcher;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.web.multipart.MultipartFile;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.math.BigDecimal;
import java.math.RoundingMode;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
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

    // ZIP 다운로드/GitHub PR 생성 양쪽이 공유하는 "파일 내용 패치" 로직.
    @Autowired
    private DependencyFixPatcher dependencyFixPatcher;

    // 저장소 없는 ZIP 경로에서 실제 install/compile 검증을 대신 해주는 격리 워커 클라이언트.
    // (LEARNING_NOTES.md 21번, build-verify-worker/) 워커 미설정 시 자동으로 이 단계를 건너뜀.
    @Autowired
    private BuildVerifyClient buildVerifyClient;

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

    // ── Grype 취약점 DB 준비 ─────────────────────────────────────────
    // 예전엔 스캔하는 Grype마다 DB를 알아서 내려받았다(auto-update). 그래서 DB가 비어 있을 때
    // 파일 여러 개를 동시에 올리면 Grype 여러 개가 같은 캐시 폴더에 동시에 다운로드하다가
    // 서로 꼬여서 "unable to download db: unexpected EOF / database does not exist"로 일부가 FAILED됐다.
    // → DB 갱신은 락을 잡고 한 번에 하나만(grype db update), 실제 스캔은 자동 갱신을 끄고 실행한다.
    private static final Object GRYPE_DB_LOCK = new Object();
    // 스캔할 때마다 원격 확인을 하지 않도록, 마지막 확인 후 이 시간 안에는 다시 확인하지 않는다.
    private static final long GRYPE_DB_CHECK_INTERVAL_MS = TimeUnit.MINUTES.toMillis(30);
    private volatile long lastGrypeDbCheckAt = 0L;

    private record GrypeRun(int exitCode, String stdout, String stderr) {
    }

    // lastGrypeDbCheckAt이 notOlderThan보다 오래됐을 때만 DB를 갱신한다.
    // 락을 기다리는 동안 다른 스레드가 이미 갱신했으면 다시 받지 않는다.
    private void ensureGrypeDb(long notOlderThan) throws IOException, InterruptedException {
        if (lastGrypeDbCheckAt >= notOlderThan) {
            return;
        }
        synchronized (GRYPE_DB_LOCK) {
            if (lastGrypeDbCheckAt >= notOlderThan) {
                return;
            }
            GrypeRun update = runGrypeCommand(List.of("db", "update"), 10);
            if (update.exitCode() != 0) {
                // 네트워크 문제 등으로 갱신만 실패한 경우: 기존 DB가 쓸 수 있으면 그걸로 계속 분석한다.
                GrypeRun status = runGrypeCommand(List.of("db", "status"), 1);
                if (status.exitCode() != 0) {
                    throw new RuntimeException("Grype 취약점 DB를 준비하지 못했습니다: " + update.stderr());
                }
                System.err.println("[grype-db] DB 갱신 실패 - 기존 DB로 계속 분석: " + update.stderr());
            }
            lastGrypeDbCheckAt = System.currentTimeMillis();
        }
    }

    private static boolean isMissingGrypeDb(String grypeLog) {
        String log = grypeLog == null ? "" : grypeLog.toLowerCase();
        return log.contains("database does not exist") || log.contains("failed to load vulnerability db");
    }

    // Grype 실행. stdout(JSON 결과)과 stderr(경고/진행 로그)를 따로 받는다.
    // (예전엔 redirectErrorStream(true)로 합쳐 읽어서 경고 한 줄만 섞여도 JSON 파싱이 깨질 수 있었음)
    private GrypeRun runGrypeCommand(List<String> args, long timeoutMinutes) throws IOException, InterruptedException {
        List<String> command = new ArrayList<>();
        command.add("/usr/local/bin/grype");
        command.addAll(args);

        Path stdoutFile = Files.createTempFile("grype-out-", ".log");
        Path stderrFile = Files.createTempFile("grype-err-", ".log");
        try {
            ProcessBuilder pb = new ProcessBuilder(command);
            pb.environment().put("GRYPE_DB_CACHE_DIR", resolveGrypeCacheDir());
            pb.environment().put("GRYPE_DB_AUTO_UPDATE", "false");
            pb.environment().put("GRYPE_CHECK_FOR_APP_UPDATE", "false");
            pb.redirectOutput(stdoutFile.toFile());
            pb.redirectError(stderrFile.toFile());

            Process process = pb.start();
            if (!process.waitFor(timeoutMinutes, TimeUnit.MINUTES)) {
                process.destroyForcibly();
                return new GrypeRun(-1, "", "Grype 실행 시간 초과(" + timeoutMinutes + "분): " + String.join(" ", args));
            }
            return new GrypeRun(process.exitValue(), Files.readString(stdoutFile), Files.readString(stderrFile));
        } finally {
            Files.deleteIfExists(stdoutFile);
            Files.deleteIfExists(stderrFile);
        }
    }

    // SBOM 하나를 스캔해서 Grype JSON 결과를 돌려준다. (분석·모니터링 공통)
    private String runGrypeScan(String sbomPath) throws IOException, InterruptedException {
        long startedAt = System.currentTimeMillis();
        ensureGrypeDb(startedAt - GRYPE_DB_CHECK_INTERVAL_MS);

        List<String> args = List.of("sbom:" + sbomPath, "-o", "json");
        GrypeRun run = runGrypeCommand(args, 10);
        if (run.exitCode() != 0 && isMissingGrypeDb(run.stderr())) {
            // DB가 지워졌거나 깨진 경우 한 번만 다시 받고 재시도
            // (startedAt 이후에 다른 스캔이 이미 받아뒀으면 다시 받지 않음)
            ensureGrypeDb(startedAt + 1);
            run = runGrypeCommand(args, 10);
        }
        if (run.exitCode() != 0) {
            throw new RuntimeException("Grype 실행 실패: " + run.stderr());
        }
        return run.stdout();
    }

    // 분석기(Syft/Grype)가 실제로 다룰 수 있는 확장자만 허용한다.
    private static final Set<String> ALLOWED_UPLOAD_EXTENSIONS =
            Set.of("zip", "json", "xml", "spdx", "cdx", "yaml", "yml");

    // ZIP 압축 해제 시 통째로 건너뛰는 폴더명(빌드 산출물 / 의존성 캐시 / VCS 메타).
    // 사용자가 zip 만들 때 직접 제외하지 않아도 되도록 서버가 알아서 걸러낸다.
    // 경로의 어느 세그먼트든 이 이름과 일치하면 그 하위 전체를 스킵한다(예: android/build, a/b/node_modules).
    private static final Set<String> EXCLUDED_DIR_NAMES = Set.of(
            "node_modules", ".venv", "venv", ".next", "build", "dist",
            ".gradle", "target", ".git", "__pycache__"
    );

    // GitHub 저장소에서 내려받은 ZIP(zipball)으로 분석을 시작한다.
    // 저장 위치/파일명 규칙/백그라운드 분석은 uploadFile과 완전히 같고, 출처(저장소·브랜치·커밋)만 추가로 기록한다.
    // 파일명은 반드시 .zip으로 끝나야 한다 - analyzeFile과 listAutoFixTargetRelativePaths가 확장자로 ZIP을 판별함.
    public ApiResponse startRepositoryAnalysis(
            Long membSeq, byte[] zipBytes, String repoFullName, String branch, String commitSha, Long prevFileSeq
    ) {
        try {
            Path uploadDir = Path.of("/tmp/sbom-uploads").toAbsolutePath().normalize();
            Files.createDirectories(uploadDir);
            Path target = uploadDir.resolve(UUID.randomUUID() + ".zip").normalize();
            if (!target.startsWith(uploadDir)) {
                return new ApiResponse(false, "잘못된 파일 경로입니다.");
            }
            Files.write(target, zipBytes);

            String shortSha = commitSha.length() > 7 ? commitSha.substring(0, 7) : commitSha;
            String displayName = sanitizeFilename(repoFullName.replace('/', '-') + "@" + shortSha + ".zip");

            SbomFile sbomFile = new SbomFile();
            sbomFile.setMembSeq(membSeq);
            sbomFile.setFileNm(displayName);
            sbomFile.setFilePath(target.toString());
            sbomFile.setFileSize((long) zipBytes.length);
            sbomFile.setStatus("ANALYZING");
            sbomFile.setSourceType("GITHUB");
            sbomFile.setRepoFullName(repoFullName);
            sbomFile.setRepoBranch(branch);
            sbomFile.setRepoCommitSha(commitSha);
            sbomFile.setPrevFileSeq(prevFileSeq);
            sbomFileRepository.save(sbomFile);

            Long fileSeq = sbomFile.getFileSeq();
            String filePath = target.toString();
            CompletableFuture.runAsync(() -> analyzeFileInBackground(filePath, displayName, fileSeq));

            Map<String, Object> data = new HashMap<>();
            data.put("fileSeq", fileSeq);
            data.put("fileName", displayName);
            data.put("status", "ANALYZING");
            data.put("repoFullName", repoFullName);
            data.put("repoBranch", branch);
            data.put("repoCommitSha", commitSha);
            data.put("prevFileSeq", prevFileSeq);
            return new ApiResponse(true, "저장소를 가져왔습니다. 분석은 백그라운드에서 진행 중입니다.", data);
        } catch (Exception e) {
            System.err.println("[REPO ANALYSIS START FAILED] " + e.getMessage());
            return new ApiResponse(false, "저장소 분석을 시작하지 못했습니다.");
        }
    }

    // 분석 기록의 출처 정보 (프론트가 "GitHub에서 가져온 분석인지", "PR을 어느 저장소로 만들지" 판단할 때 사용)
    private void putSourceInfo(Map<String, Object> target, SbomFile file) {
        target.put("sourceType", file.getSourceType() == null ? "UPLOAD" : file.getSourceType());
        target.put("repoFullName", file.getRepoFullName());
        target.put("repoBranch", file.getRepoBranch());
        target.put("repoCommitSha", file.getRepoCommitSha());
        target.put("prevFileSeq", file.getPrevFileSeq());
    }

    public ApiResponse uploadFile(MultipartFile file, Long membSeq) {
        try {
            // 1. 저장할 폴더 경로 (절대 경로로 고정)
            Path uploadDir = Path.of("/tmp/sbom-uploads").toAbsolutePath().normalize();
            Files.createDirectories(uploadDir);

            // 2. 원본 파일명에서 경로 요소를 완전히 제거한다.
            //    getOriginalFilename()은 클라이언트가 보낸 값이고, 서블릿 컨테이너가 "../" 를
            //    걸러주지 않는다. 예전엔 이 값을 그대로 경로에 이어 붙여서
            //    filename="../../../home/ubuntu/.ssh/authorized_keys" 같은 입력으로
            //    업로드 폴더 밖에 임의 파일을 쓰는 게 가능했다.
            String originalName = sanitizeFilename(file.getOriginalFilename());

            // 3. 형식 검사
            //    - 버전 정보가 없어 분석이 안 되는 의존성 파일(package.json 등)은 대신 올릴 파일을 안내
            //    - 의존성 파일(lock 파일, pom.xml, .jar 등)은 확장자와 상관없이 파일명으로 허용
            //    - 그 외에는 SBOM/ZIP 확장자 화이트리스트
            String unsupportedHint = DependencyFileDetector.unsupportedHint(originalName);
            if (unsupportedHint != null) {
                return new ApiResponse(false, unsupportedHint);
            }
            String ext = extensionOf(originalName);
            boolean dependencyFile = DependencyFileDetector.isDependencyFile(originalName);
            if (!dependencyFile && !ALLOWED_UPLOAD_EXTENSIONS.contains(ext)) {
                return new ApiResponse(false, "지원하지 않는 파일 형식입니다: " + originalName);
            }

            // 4. 디스크에 저장할 이름은 전적으로 서버가 정한다 (UUID + 검증된 확장자).
            //    사용자 파일명은 DB 표시용(fileNm)으로만 쓰고 파일 시스템 경로에는 섞지 않는다.
            String savedName = UUID.randomUUID() + "." + ext;
            Path target = uploadDir.resolve(savedName).normalize();
            if (!target.startsWith(uploadDir)) {
                // savedName은 서버 생성값이라 여기 걸릴 일은 없지만, 방어적으로 재확인
                return new ApiResponse(false, "잘못된 파일 경로입니다.");
            }

            // 5. 파일 저장
            file.transferTo(target.toFile());
            String filePath = target.toString();

            // 6. DB에 파일 정보 저장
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
            // 내부 예외 원문은 클라이언트에 노출하지 않는다. 원인은 서버 로그로만.
            System.err.println("[UPLOAD FAILED] " + e.getMessage());
            return new ApiResponse(false, "파일 업로드에 실패했습니다.");
        }
    }

    // 클라이언트가 보낸 파일명에서 디렉터리 요소/제어문자/상위경로 표기를 모두 제거하고
    // 순수 파일명만 남긴다. (경로 조작 방지)
    private String sanitizeFilename(String rawName) {
        if (rawName == null || rawName.isBlank()) {
            return "upload";
        }
        // 윈도우/유닉스 경로 구분자 모두 처리 후 마지막 세그먼트만 취함
        String name = rawName.replace('\\', '/');
        name = name.substring(name.lastIndexOf('/') + 1);
        // 개행/탭/제어문자 제거, 남아있는 ".." 표기 제거
        name = name.replaceAll("[\\r\\n\\t]", "").replaceAll("\\p{Cntrl}", "");
        name = name.replace("..", "");
        name = name.trim();
        return name.isBlank() ? "upload" : name;
    }

    private String extensionOf(String filename) {
        int dot = filename.lastIndexOf('.');
        if (dot < 0 || dot == filename.length() - 1) {
            return "";
        }
        return filename.substring(dot + 1).toLowerCase();
    }

    // fileSeq가 requesterMembSeq 소유인지 확인. 존재하지 않거나 남의 파일이면 예외.
    // (없는 fileSeq와 남의 fileSeq를 같은 방식으로 다뤄서, 존재 여부로 다른 사람 파일 유무를 추측 못 하게 한다)
    // GithubPrService도 동일한 소유권 검사를 그대로 재사용하도록 public으로 둔다
    // (같은 보안 로직을 두 곳에 따로 구현하면 나중에 한쪽만 고쳐져서 어긋나는 게 더 위험하다).
    public SbomFile requireOwnedFile(Long fileSeq, Long requesterMembSeq) {
        SbomFile file = sbomFileRepository.findById(fileSeq)
                .orElseThrow(() -> new FileAccessDeniedException("파일 정보를 찾을 수 없습니다."));
        if (!file.getMembSeq().equals(requesterMembSeq)) {
            throw new FileAccessDeniedException("본인 소유의 파일만 조회할 수 있습니다.");
        }
        return file;
    }

    public ApiResponse getScanResults(Long fileSeq, Long requesterMembSeq) {
        requireOwnedFile(fileSeq, requesterMembSeq);
        List<ScanResult> results = ScanResultDedup.dedupe(scanResultRepository.findByFileSeq(fileSeq));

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
        data.put("scanCount", ScanResultDedup.dedupe(scanResultRepository.findByFileSeq(fileSeq)).size());
        data.put("componentCount", sbomComponentRepository.findByFileSeq(fileSeq).size());
        putSourceInfo(data, file);

        // "다시 분석" 기록이면 직전 분석의 취약점 수도 같이 내려서 수정 전/후를 바로 비교할 수 있게 한다.
        // 직전 기록이 삭제됐거나 다른 회원 것이면(정상적으론 불가) 비교 정보를 넣지 않는다.
        Long prevFileSeq = file.getPrevFileSeq();
        if (prevFileSeq != null) {
            sbomFileRepository.findById(prevFileSeq)
                    .filter(prev -> prev.getMembSeq().equals(requesterMembSeq))
                    .ifPresent(prev -> {
                        data.put("prevScanCount", ScanResultDedup.dedupe(scanResultRepository.findByFileSeq(prevFileSeq)).size());
                        data.put("prevCommitSha", prev.getRepoCommitSha());
                    });
        }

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
        Map<Long, List<ScanResult>> resultsByFile = loadResultsByFile(fileSeqsOf(files));
        Map<Long, List<SbomComponent>> componentsByFile = loadComponentsByFile(fileSeqsOf(files));

        for (SbomFile file : files) {
            List<ScanResult> results = resultsByFile.getOrDefault(file.getFileSeq(), List.of());
            List<SbomComponent> components = componentsByFile.getOrDefault(file.getFileSeq(), List.of());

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
            item.putAll(buildPolicySummary(file.getStatus(), results, components));
            putSourceInfo(item, file);

            fileList.add(item);
        }

        Map<String, Object> data = new HashMap<>();
        data.put("files", fileList);

        return new ApiResponse(true, "파일 분석 목록 조회 성공", data);
    }

    public ApiResponse getDashboardSummary(Long membSeq) {
        List<SbomFile> files = findFilesForMember(membSeq);
        // 내 파일들의 취약점·구성요소만 쿼리 2번으로 가져온다. (예전: findAll()로 전체 회원 데이터를 읽고 자바에서 거름)
        Map<Long, List<ScanResult>> resultsByFile = loadResultsByFile(fileSeqsOf(files));
        Map<Long, List<SbomComponent>> componentsByFile = loadComponentsByFile(fileSeqsOf(files));
        List<ScanResult> allResults = resultsByFile.values().stream()
                .flatMap(List::stream)
                .collect(Collectors.toList());
        int totalComponents = componentsByFile.values().stream().mapToInt(List::size).sum();
        List<Map<String, Object>> latestFiles = new ArrayList<>();
        List<Map<String, Object>> riskyFiles = new ArrayList<>();

        long criticalCount = countSeverity(allResults, "Critical");
        long highCount = countSeverity(allResults, "High");
        long mediumCount = countSeverity(allResults, "Medium");
        long lowCount = countSeverity(allResults, "Low");
        long doneCount = files.stream().filter(file -> "DONE".equalsIgnoreCase(file.getStatus())).count();
        long failedCount = files.stream().filter(file -> "FAILED".equalsIgnoreCase(file.getStatus())).count();
        long analyzingCount = files.stream().filter(file -> "ANALYZING".equalsIgnoreCase(file.getStatus())).count();

        // 파일별 요약은 한 번만 만든다. (예전: 최신 5개용 + 위험도 정렬용으로 파일마다 두 번 계산)
        List<Map<String, Object>> summaries = files.stream()
                .map(file -> buildFileSummary(
                        file,
                        resultsByFile.getOrDefault(file.getFileSeq(), List.of()),
                        componentsByFile.getOrDefault(file.getFileSeq(), List.of())))
                .collect(Collectors.toList());

        latestFiles.addAll(summaries.subList(0, Math.min(5, summaries.size())));

        summaries.stream()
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
        data.put("totalComponents", totalComponents);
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

    private static List<Long> fileSeqsOf(List<SbomFile> files) {
        return files.stream().map(SbomFile::getFileSeq).collect(Collectors.toList());
    }

    // 파일 여러 개의 취약점을 쿼리 한 번으로 가져와 파일별로 묶는다. (파일마다 조회하던 N+1 제거)
    // 중복 제거 기준에 파일 번호가 들어 있어서, 한꺼번에 dedupe해도 파일별로 하던 것과 결과가 같다.
    private Map<Long, List<ScanResult>> loadResultsByFile(List<Long> fileSeqs) {
        if (fileSeqs.isEmpty()) {
            return Map.of();
        }
        return ScanResultDedup.dedupe(scanResultRepository.findByFileSeqIn(fileSeqs)).stream()
                .collect(Collectors.groupingBy(ScanResult::getFileSeq));
    }

    private Map<Long, List<SbomComponent>> loadComponentsByFile(List<Long> fileSeqs) {
        if (fileSeqs.isEmpty()) {
            return Map.of();
        }
        return sbomComponentRepository.findByFileSeqIn(fileSeqs).stream()
                .collect(Collectors.groupingBy(SbomComponent::getFileSeq));
    }

    private Map<String, Object> buildFileSummary(SbomFile file, List<ScanResult> results, List<SbomComponent> components) {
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
        item.putAll(buildPolicySummary(file.getStatus(), results, components));
        return item;
    }

    // 분석이 실패했거나 아직 진행 중이면 취약점 0건이 "안전"을 뜻하지 않으므로 판정하지 않는다.
    // (판정 값이 null이면 프론트가 정책 칸을 "-"로 표시)
    private static boolean isPolicyUnavailable(String status) {
        return "FAILED".equalsIgnoreCase(status) || "ANALYZING".equalsIgnoreCase(status);
    }

    // 통과인데 취약점이 남아 있으면 "안전"으로 오해하지 않게 건수를 같이 보여준다.
    private static String passLabel(int findingCount, boolean detailed) {
        if (findingCount == 0) {
            return detailed ? "통과" : "정책 통과";
        }
        return detailed
                ? "통과 (취약점 " + findingCount + "건 · 차단 기준 미만)"
                : "통과 (취약점 " + findingCount + "건)";
    }

    private static String passSummary(int findingCount) {
        if (findingCount == 0) {
            return "현재 기본 정책 기준을 통과했습니다.";
        }
        return "취약점 " + findingCount + "건이 있지만 배포 차단·검토 기준(Critical, 금지 패키지, High 5건 이상, "
                + "주의 라이선스, 수정 버전 없음)에는 해당하지 않습니다. 가능하면 수정 버전으로 올리는 것을 권장합니다.";
    }

    private Map<String, Object> buildPolicySummary(String status, List<ScanResult> results, List<SbomComponent> components) {
        if (isPolicyUnavailable(status)) {
            Map<String, Object> none = new LinkedHashMap<>();
            none.put("policyDecision", null);
            none.put("policyDecisionLabel", null);
            none.put("policySummary", "FAILED".equalsIgnoreCase(status)
                    ? "분석이 실패해 정책을 판정할 수 없습니다."
                    : "분석이 끝나면 정책을 판정합니다.");
            return none;
        }
        // 구성요소를 하나도 못 찾았으면 "취약점 0건 = 통과"가 아니라 판정할 대상이 없는 것
        if (components.isEmpty() && results.isEmpty()) {
            Map<String, Object> none = new LinkedHashMap<>();
            none.put("policyDecision", null);
            none.put("policyDecisionLabel", null);
            none.put("policySummary", "분석할 구성요소를 찾지 못해 정책을 판정할 수 없습니다.");
            return none;
        }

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
            decisionLabel = passLabel(results.size(), false);
            policySummary = passSummary(results.size());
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
        List<ScanResult> results = ScanResultDedup.dedupe(scanResultRepository.findByFileSeq(fileSeq));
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
        SbomFile policyFile = requireOwnedFile(fileSeq, requesterMembSeq);
        if (isPolicyUnavailable(policyFile.getStatus())) {
            boolean failed = "FAILED".equalsIgnoreCase(policyFile.getStatus());
            Map<String, Object> none = new LinkedHashMap<>();
            none.put("fileSeq", fileSeq);
            none.put("decision", "NONE");
            none.put("decisionLabel", failed ? "판정 불가" : "판정 대기");
            none.put("summary", failed
                    ? "분석이 실패해 정책을 판정할 수 없습니다. 파일을 다시 업로드해주세요."
                    : "분석이 끝나면 정책을 판정합니다.");
            none.put("criticalCount", 0);
            none.put("highCount", 0);
            none.put("mediumCount", 0);
            none.put("missingFixCount", 0);
            none.put("violations", List.of());
            none.put("passedRules", List.of());
            return new ApiResponse(true, "정책 판정 조회 성공", none);
        }
        List<ScanResult> results = ScanResultDedup.dedupe(scanResultRepository.findByFileSeq(fileSeq));
        List<SbomComponent> components = sbomComponentRepository.findByFileSeq(fileSeq);
        if (components.isEmpty() && results.isEmpty()) {
            // 예: 의존성 파일 없이 소스코드만 든 ZIP → 취약점 0건이지만 "안전"이 아니라 검사할 게 없었던 것
            Map<String, Object> none = new LinkedHashMap<>();
            none.put("fileSeq", fileSeq);
            none.put("decision", "NONE");
            none.put("decisionLabel", "판정 불가");
            none.put("summary", "분석할 구성요소(라이브러리)를 찾지 못해 정책을 판정할 수 없습니다. "
                    + "프로젝트 ZIP이면 package-lock.json, requirements.txt, pom.xml 같은 의존성 파일이 들어 있는지 확인해주세요.");
            none.put("criticalCount", 0);
            none.put("highCount", 0);
            none.put("mediumCount", 0);
            none.put("missingFixCount", 0);
            none.put("violations", List.of());
            none.put("passedRules", List.of());
            return new ApiResponse(true, "정책 판정 조회 성공", none);
        }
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
        String decisionLabel = hasBlock ? "배포 차단" : hasReview ? "검토 필요" : passLabel(results.size(), true);
        String summary = hasBlock
                ? "정책 기준을 위반한 항목이 있어 배포 전 수정이 필요합니다."
                : hasReview
                ? "차단 대상은 아니지만 배포 전 보안/라이선스 검토가 필요합니다."
                : passSummary(results.size());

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

    // 반환한 ZIP은 임시 파일이다. 호출한 쪽(컨트롤러)이 응답을 보낸 뒤 지운다.
    public Path createFixedZip(Long fileSeq, Long requesterMembSeq) {
        Path fixSourceDir = null;
        Path fixedZipOnError = null;
        try {
            SbomFile sbomFile = requireOwnedFile(fileSeq, requesterMembSeq);

            String originalName = safeText(sbomFile.getFileNm()).toLowerCase();
            if (!originalName.endsWith(".zip")) {
                throw new FixZipException("ZIP 업로드 파일만 자동 수정 ZIP을 만들 수 있습니다.");
            }

            Map<String, String> npmFixVersions = getBestFixVersions(fileSeq, Set.of("npm"));
            Map<String, String> javaFixVersions = getBestFixVersions(fileSeq, Set.of("java", "java-archive"));
            if (npmFixVersions.isEmpty() && javaFixVersions.isEmpty()) {
                throw new FixZipException("자동 수정 가능한 취약점이 없습니다.");
            }

            Path extractDir = Files.createTempDirectory("sbom-fix-source-");
            fixSourceDir = extractDir;
            unzipSafely(Path.of(sbomFile.getFilePath()), extractDir);

            int changedFiles = applyNpmFixes(extractDir, npmFixVersions);
            changedFiles += applyMavenFixes(extractDir, javaFixVersions);
            if (changedFiles == 0) {
                throw new FixZipException("수정할 package.json, package-lock.json 또는 pom.xml을 찾지 못했습니다.");
            }

            // GitHub PR 경로는 대상 저장소의 GitHub Actions에서 설치/빌드를 검증받을 수 있지만,
            // ZIP 다운로드는 그냥 파일 뭉치라 그런 검증을 받을 곳이 없었다. 그래서 격리 빌드검증
            // 워커(LEARNING_NOTES.md 21번)에 직접 물어봐서 실제로 install/compile이 되는지 확인하고,
            // 워커가 없거나 실패하면(네트워크 문제 등) 기존처럼 "검증 안 됨" 경고문으로 폴백한다.
            // npm/Java 검증을 순차로 돌리면 둘 다 있는 프로젝트는 대기 시간이 거의 두 배가 됨.
            // 워커 호출은 서로 독립적(서로 다른 zip, 서로 다른 컨테이너)이라 동시에 돌려도 안전해서 병렬화함.
            CompletableFuture<BuildVerifyClient.VerifyResult> npmFuture =
                    CompletableFuture.supplyAsync(() -> runNpmVerification(extractDir, npmFixVersions));
            CompletableFuture<BuildVerifyClient.VerifyResult> javaFuture =
                    CompletableFuture.supplyAsync(() -> runJavaVerification(extractDir, javaFixVersions));
            BuildVerifyClient.VerifyResult npmVerify = npmFuture.join();
            BuildVerifyClient.VerifyResult javaVerify = javaFuture.join();
            writeFixSummaryFile(extractDir, fileSeq, npmFixVersions, javaFixVersions, npmVerify, javaVerify);

            Path outputZip = Files.createTempFile("fixed-" + fileSeq + "-", ".zip");
            fixedZipOnError = outputZip;
            zipDirectory(extractDir, outputZip);
            fixedZipOnError = null; // 정상 완료 → 지우지 않고 돌려줌
            return outputZip;
        } catch (FileAccessDeniedException | FixZipException e) {
            // 소유권 오류(403)와 "수정할 게 없음" 같은 사용자 안내용 오류(400)는 그대로 던져서
            // GlobalExceptionHandler가 메시지를 담아 응답하게 한다.
            // (아래 catch (Exception e)에 잡히면 500으로 뭉개지고, server.error.include-message=never라
            //  프론트에는 이유 없이 "만들지 못했습니다"만 보였음)
            throw e;
        } catch (Exception e) {
            // 이 catch가 예외를 조용히 감싸기만 하고 로그를 안 남겨서, 정확히 어느 단계에서
            // 실패했는지(압축 해제/버전 수정/빌드검증 호출/재압축) 로그로 구분이 안 됐던 문제가 있었음.
            System.err.println("[fix-zip][fileSeq=" + fileSeq + "] 수정된 ZIP 생성 실패: " + e);
            e.printStackTrace();
            throw new RuntimeException("수정된 ZIP 생성 실패: " + e.getMessage(), e);
        } finally {
            // 예전엔 압축 해제한 작업 폴더를 지우지 않아서 다운로드할 때마다 /tmp에 쌓였다.
            deleteDirectoryQuietly(fixSourceDir);
            if (fixedZipOnError != null) {
                try {
                    Files.deleteIfExists(fixedZipOnError);
                } catch (IOException ignored) {
                    // 아래 정기 정리(cleanupStaleTempFiles)가 다시 지운다
                }
            }
        }
    }

    // ── 임시 파일 정기 정리 (안전장치) ──────────────────────────────
    // 정상 흐름에선 각자 finally에서 지우지만, 서버가 분석 도중 꺼지는 등으로 남은 것과
    // 예전 버전이 남긴 것을 치운다. 이 서비스가 만드는 접두어만 지우고,
    // 업로드 원본 폴더(/tmp/sbom-uploads)는 접두어가 달라서 절대 대상이 되지 않는다.
    private static final List<String> TEMP_PREFIXES = List.of(
            "sbom-extract-", "syft-sbom-", "sbom-dependency-", "sbom-converted-", "sbom-yaml-",
            "sbom-fix-source-", "sbom-fix-scan-", "fixed-", "grype-out-", "grype-err-",
            "sbom-monitor-", "syft-monitor-", "syft-log-"
    );
    // 분석·다운로드가 이보다 오래 걸리는 일은 없으므로 그보다 오래된 것만 지운다.
    private static final long STALE_TEMP_AGE_MS = TimeUnit.HOURS.toMillis(6);

    @Scheduled(cron = "0 30 * * * *") // 매시 30분
    public void cleanupStaleTempFiles() {
        Path tmpDir = Path.of(System.getProperty("java.io.tmpdir"));
        long cutoff = System.currentTimeMillis() - STALE_TEMP_AGE_MS;
        int removed = 0;
        try (var entries = Files.list(tmpDir)) {
            for (Path entry : (Iterable<Path>) entries::iterator) {
                String name = entry.getFileName().toString();
                if (TEMP_PREFIXES.stream().noneMatch(name::startsWith)) {
                    continue;
                }
                try {
                    if (Files.getLastModifiedTime(entry).toMillis() > cutoff) {
                        continue;
                    }
                    if (Files.isDirectory(entry)) {
                        deleteDirectoryQuietly(entry);
                    } else {
                        Files.deleteIfExists(entry);
                    }
                    removed++;
                } catch (IOException e) {
                    System.err.println("[tmp-cleanup] 삭제 실패: " + entry + " - " + e.getMessage());
                }
            }
        } catch (IOException e) {
            System.err.println("[tmp-cleanup] 임시 폴더 조회 실패: " + e.getMessage());
            return;
        }
        if (removed > 0) {
            System.out.println("[tmp-cleanup] 오래된 임시 파일/폴더 " + removed + "개 삭제");
        }
    }

    // npmFixVersions가 있으면, package.json이 있는 가장 얕은(루트에 가까운) 디렉터리를 통째로
    // 압축해서 워커에 보내 npm install 검증을 요청한다. package.json을 못 찾으면 건너뜀(attempted=false).
    private BuildVerifyClient.VerifyResult runNpmVerification(Path extractDir, Map<String, String> npmFixVersions) {
        if (npmFixVersions.isEmpty() || !buildVerifyClient.isConfigured()) {
            return null;
        }
        try {
            Path npmRoot = findShallowestPackageJsonDir(extractDir);
            if (npmRoot == null) {
                return null;
            }
            byte[] zipBytes = zipDirectoryToBytes(npmRoot);
            return buildVerifyClient.verify(zipBytes, "npm", null);
        } catch (Exception e) {
            System.err.println("[fix-zip] npm 검증 준비 실패: " + e.getMessage());
            return null;
        }
    }

    // javaFixVersions가 있으면, 첫 번째로 발견되는 pom.xml의 디렉터리를 압축해서 워커에 보내
    // mvn compile 검증을 요청한다. pom.xml에서 Java 버전을 추정해 그 버전으로 검증하게 한다.
    private BuildVerifyClient.VerifyResult runJavaVerification(Path extractDir, Map<String, String> javaFixVersions) {
        if (javaFixVersions.isEmpty() || !buildVerifyClient.isConfigured()) {
            return null;
        }
        try {
            Path pomFile = findFirstPomFile(extractDir);
            if (pomFile == null) {
                return null;
            }
            String javaVersion = extractJavaVersion(Files.readString(pomFile));
            byte[] zipBytes = zipDirectoryToBytes(pomFile.getParent());
            return buildVerifyClient.verify(zipBytes, "java", javaVersion);
        } catch (Exception e) {
            System.err.println("[fix-zip] java 검증 준비 실패: " + e.getMessage());
            return null;
        }
    }

    private Path findShallowestPackageJsonDir(Path root) throws IOException {
        try (var stream = Files.walk(root)) {
            return stream
                    .filter(Files::isRegularFile)
                    .filter(p -> "package.json".equals(p.getFileName().toString()))
                    .min(Comparator.comparingInt(Path::getNameCount))
                    .map(Path::getParent)
                    .orElse(null);
        }
    }

    private Path findFirstPomFile(Path root) throws IOException {
        try (var stream = Files.walk(root)) {
            return stream
                    .filter(Files::isRegularFile)
                    .filter(p -> "pom.xml".equals(p.getFileName().toString()))
                    .min(Comparator.comparingInt(Path::getNameCount))
                    .orElse(null);
        }
    }

    // GithubPrService.extractJavaVersion()과 동일한 판단 기준(같은 정규식) - 저장소 연동이 아니라
    // 로컬에서 압축 해제된 파일을 다루는 맥락이라 별도 구현을 둔다.
    private String extractJavaVersion(String pomXml) {
        String[] patterns = {
                "<maven\\.compiler\\.release>\\s*([0-9.]+)\\s*</maven\\.compiler\\.release>",
                "<maven\\.compiler\\.target>\\s*([0-9.]+)\\s*</maven\\.compiler\\.target>",
                "<maven\\.compiler\\.source>\\s*([0-9.]+)\\s*</maven\\.compiler\\.source>",
                "<java\\.version>\\s*([0-9.]+)\\s*</java\\.version>"
        };
        for (String pattern : patterns) {
            var matcher = java.util.regex.Pattern.compile(pattern).matcher(pomXml);
            if (matcher.find()) {
                String version = matcher.group(1);
                return version.startsWith("1.") ? version.substring(2) : version;
            }
        }
        return null;
    }

    // 디렉터리 하나를 파일로 안 쓰고 바로 메모리에서 zip 바이트로 만든다(워커에 업로드하기 위함).
    private byte[] zipDirectoryToBytes(Path sourceDir) throws IOException {
        var baos = new java.io.ByteArrayOutputStream();
        try (
                ZipOutputStream zos = new ZipOutputStream(baos);
                var stream = Files.walk(sourceDir)
        ) {
            List<Path> paths = stream.sorted(Comparator.comparing(Path::toString)).toList();
            for (Path path : paths) {
                if (path.equals(sourceDir) || isInExcludedDir(sourceDir.relativize(path).toString())) {
                    continue;
                }
                String entryName = sourceDir.relativize(path).toString();
                if (Files.isDirectory(path)) {
                    zos.putNextEntry(new ZipEntry(entryName.endsWith("/") ? entryName : entryName + "/"));
                    zos.closeEntry();
                    continue;
                }
                zos.putNextEntry(new ZipEntry(entryName));
                Files.copy(path, zos);
                zos.closeEntry();
            }
        }
        return baos.toByteArray();
    }

    // ZIP 안에 남기는 "이 자동 수정, 검증 결과" 안내 파일.
    // GithubPrService의 PR 본문과 같은 취지 - 여긴 GitHub Actions가 없어서 파일로 남긴다.
    // npmVerify/javaVerify는 null일 수 있음(해당 타입 수정이 없거나, 워커가 설정 안 된 경우).
    private void writeFixSummaryFile(
            Path extractDir, Long fileSeq, Map<String, String> npmFixVersions, Map<String, String> javaFixVersions,
            BuildVerifyClient.VerifyResult npmVerify, BuildVerifyClient.VerifyResult javaVerify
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

        boolean hasMajorBump = false;
        StringBuilder body = new StringBuilder();
        body.append("이 파일은 ZeroCheck SBOM이 자동으로 만든 안내문입니다.\n");
        body.append("=================================================\n\n");

        boolean anyAttempted = (npmVerify != null && npmVerify.attempted) || (javaVerify != null && javaVerify.attempted);
        boolean anyFailed = (npmVerify != null && npmVerify.attempted && !npmVerify.success)
                || (javaVerify != null && javaVerify.attempted && !javaVerify.success);

        if (anyAttempted) {
            body.append(anyFailed
                    ? "[중요] 격리된 환경에서 실제로 설치(npm)/컴파일(Java)을 돌려봤고, 문제를 발견했습니다.\n\n"
                    : "[확인됨] 격리된 환경에서 실제로 설치(npm)/컴파일(Java)을 돌려봤고, 정상 통과했습니다.\n\n");
            appendVerifySection(body, "npm (package.json)", npmVerify);
            appendVerifySection(body, "Java (pom.xml)", javaVerify);
            body.append("주의: npm은 \"설치(npm install)가 되는가\", Java는 \"컴파일이 되는가\"까지만 확인한 것입니다.\n");
            body.append("(npm은 실제 프로덕션 빌드까지는 돌리지 않습니다 - 버전과 무관한 이유로 빌드가 실패해 오탐이 생기는 것을 피하기 위함입니다.)\n");
            body.append("이 프로젝트의 실제 테스트/기능이 정상 동작하는지는 별도로 직접 확인하세요.\n\n");
        } else {
            body.append("[중요] 이 ZIP 안의 버전 변경은 빌드/설치 검증을 거치지 않았습니다.\n");
            String reason = npmVerify != null ? npmVerify.failureReason
                    : javaVerify != null ? javaVerify.failureReason : null;
            if (reason != null && !reason.isBlank()) {
                body.append("(사유: ").append(reason).append(")\n");
            }
            body.append("취약점 DB가 알려주는 수정 버전으로 package.json/pom.xml의 버전 숫자만 바꿨을 뿐,\n");
            body.append("이 프로젝트에서 실제로 설치/빌드/실행이 되는지는 확인하지 않았습니다.\n");
            body.append("반드시 적용 후 npm install / mvn compile 등을 직접 실행해서 확인한 뒤 사용하세요.\n");
            body.append("(GitHub 저장소가 있다면 \"GitHub PR로 자동 수정 올리기\" 기능은 이 검증을 자동으로 해줍니다.)\n\n");
        }

        body.append("변경된 패키지 목록\n");
        body.append("-------------------------------------------------\n");
        for (Map.Entry<String, String> entry : allFixes.entrySet()) {
            ScanResult match = bestMatchByPkg.get(entry.getKey());
            String currentVersion = match != null ? match.getPkgVersion() : "-";
            boolean majorBump = isMajorVersionBump(currentVersion, entry.getValue());
            if (majorBump) {
                hasMajorBump = true;
            }
            body.append("- ").append(entry.getKey())
                    .append(": ").append(currentVersion).append(" -> ").append(entry.getValue())
                    .append(majorBump ? "  [!! Major 버전 변경 !!]" : "")
                    .append("\n");
        }

        if (hasMajorBump) {
            body.append("\n[!!] Major 버전으로 올라간 패키지가 있습니다.\n");
            body.append("Major 버전 업그레이드는 API/동작 방식이 바뀌어 애플리케이션이 깨질 가능성이 특히 높으니\n");
            body.append("더 꼼꼼히 확인해주세요.\n");
        }

        try {
            Files.writeString(extractDir.resolve("ZCS_주의사항.txt"), body.toString());
        } catch (IOException e) {
            // 안내 파일 하나 못 쓴다고 전체 다운로드를 실패시키진 않는다 - 로그만 남긴다.
            System.err.println("[fix-zip] 안내 파일 작성 실패: " + e.getMessage());
        }
    }

    // 워커 검증 결과 하나(npm 또는 java)를 사람이 읽을 안내문 형태로 붙인다.
    // result가 null이거나 attempted=false면(해당 타입 수정이 없었거나 워커 미도달) 아무것도 안 씀 -
    // "검증 안 됨" 총평은 writeFixSummaryFile 상단에서 이미 처리함.
    private void appendVerifySection(StringBuilder body, String label, BuildVerifyClient.VerifyResult result) {
        if (result == null || !result.attempted) {
            return;
        }
        body.append("- ").append(label).append(": ")
                .append(result.success ? "성공" : (result.timedOut ? "시간 초과" : "실패"))
                .append("\n");
        for (String warning : result.criticalWarnings) {
            body.append("    [!!] ").append(warning).append("\n");
        }
        for (String warning : result.warnings) {
            body.append("    [!] ").append(warning).append("\n");
        }
        if (!result.success && result.criticalWarnings.isEmpty() && !result.timedOut) {
            // exit code 실패인데 critical 경고로 안 잡힌 경우 - 원인 로그 일부라도 보여줌
            String logSnippet = result.log.length() > 500 ? result.log.substring(result.log.length() - 500) : result.log;
            if (!logSnippet.isBlank()) {
                body.append("    로그(마지막 500자):\n");
                for (String line : logSnippet.split("\n")) {
                    body.append("      ").append(line).append("\n");
                }
            }
        }
        body.append("\n");
    }

    // 현재 버전과 수정 버전의 첫 번째 숫자(major)가 다르면 major 버전 변경으로 간주.
    // GithubPrService의 동일 로직과 같은 판단 기준 (버전 파싱 실패 시 안전하게 false).
    private boolean isMajorVersionBump(String currentVersion, String targetVersion) {
        Integer currentMajor = parseMajorVersionPart(currentVersion);
        Integer targetMajor = parseMajorVersionPart(targetVersion);
        if (currentMajor == null || targetMajor == null) {
            return false;
        }
        return !currentMajor.equals(targetMajor);
    }

    private Integer parseMajorVersionPart(String version) {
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

    // GitHub PR 생성 흐름에서 "어떤 파일을 고쳐야 하는지" 판단할 때 재사용한다.
    // 원본 업로드가 ZIP이면 실제 프로젝트 구조를 훑어서(createFixedZip과 동일한 방식) 상대경로를 찾고,
    // ZIP이 아니면(SBOM 파일을 직접 업로드한 경우) 프로젝트 구조를 알 수 없으므로 저장소 루트의
    // 표준 위치를 기본값으로 사용한다.
    private static final List<String> DEFAULT_ROOT_FIX_TARGET_PATHS =
            List.of("package.json", "package-lock.json", "pom.xml");

    public List<String> listAutoFixTargetRelativePaths(Long fileSeq, Long requesterMembSeq) {
        SbomFile sbomFile = requireOwnedFile(fileSeq, requesterMembSeq);
        String originalName = safeText(sbomFile.getFileNm()).toLowerCase();
        if (!originalName.endsWith(".zip")) {
            return DEFAULT_ROOT_FIX_TARGET_PATHS;
        }

        Path extractDir = null;
        try {
            extractDir = Files.createTempDirectory("sbom-fix-scan-");
            unzipSafely(Path.of(sbomFile.getFilePath()), extractDir);

            Path targetDir = extractDir;
            try (var stream = Files.walk(extractDir)) {
                return stream
                        .filter(Files::isRegularFile)
                        .filter(path -> {
                            String name = path.getFileName().toString();
                            return "package.json".equals(name)
                                    || "package-lock.json".equals(name)
                                    || "pom.xml".equals(name);
                        })
                        .map(path -> targetDir.relativize(path).toString().replace('\\', '/'))
                        .sorted()
                        .toList();
            }
        } catch (IOException e) {
            throw new RuntimeException("업로드된 프로젝트 구조를 읽지 못했습니다: " + e.getMessage(), e);
        } finally {
            deleteDirectoryQuietly(extractDir);
        }
    }

    private void deleteDirectoryQuietly(Path dir) {
        if (dir == null) {
            return;
        }
        try (var stream = Files.walk(dir)) {
            stream.sorted(Comparator.reverseOrder()).forEach(p -> p.toFile().delete());
        } catch (IOException e) {
            System.err.println("[cleanup] 임시 디렉터리 삭제 실패: " + dir + " - " + e.getMessage());
        }
    }

    // 분석은 서버 메모리 안의 백그라운드 작업이라, 분석 도중 서버가 꺼지면(배포 재시작 등) 그 작업은 사라지고
    // DB 상태만 ANALYZING으로 영원히 남는다 → 로딩 화면 무한 대기, 삭제·다시 분석 불가.
    // 서버가 뜬 직후에는 실제로 돌고 있는 분석이 하나도 없으므로, 남아 있는 ANALYZING은 전부 중단된 것으로 보고 FAILED 처리한다.
    // (서버 1대 구조 전제. 여러 대로 늘리면 다른 서버가 돌리는 분석까지 FAILED로 바꾸므로 다른 방식이 필요)
    @EventListener(ApplicationReadyEvent.class)
    public void failInterruptedAnalyses() {
        List<SbomFile> interrupted = sbomFileRepository.findByStatus("ANALYZING");
        if (interrupted.isEmpty()) {
            return;
        }
        interrupted.forEach(file -> file.setStatus("FAILED"));
        sbomFileRepository.saveAll(interrupted);
        System.out.println("[startup] 서버 재시작으로 중단된 분석 " + interrupted.size() + "건을 FAILED로 변경: "
                + interrupted.stream().map(SbomFile::getFileSeq).toList());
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
                // 예전엔 압축 해제 폴더와 생성 SBOM을 지우지 않아서 분석할 때마다 /tmp에 쌓였다.
                Path extractDir = Files.createTempDirectory("sbom-extract-");
                Path generatedSbom = null;
                try {
                    unzipSafely(Path.of(filePath), extractDir);
                    generatedSbom = Files.createTempFile("syft-sbom-", ".json");
                    runSyft(extractDir, generatedSbom);
                    saveComponents(generatedSbom.toString(), fileSeq);
                    return runGrype(generatedSbom.toString(), fileSeq);
                } finally {
                    if (generatedSbom != null) {
                        Files.deleteIfExists(generatedSbom);
                    }
                    deleteDirectoryQuietly(extractDir);
                }
            }

            // 의존성 파일(lock 파일, pom.xml, .jar 등)은 SBOM이 아니므로 Syft로 SBOM을 먼저 만든다.
            // pom.xml / package-lock.json / pnpm-lock.yaml은 확장자가 SBOM과 같아서 아래 SBOM 분기보다 먼저 확인해야 한다.
            String dependencyFileName = DependencyFileDetector.canonicalName(originalName);
            if (dependencyFileName != null) {
                return analyzeDependencyFile(Path.of(filePath), dependencyFileName, fileSeq);
            }

            if (
                    lowerName.endsWith(".json")
                            || lowerName.endsWith(".xml")
                            || lowerName.endsWith(".spdx")
                            || lowerName.endsWith(".cdx")
                            || lowerName.endsWith(".yaml")
                            || lowerName.endsWith(".yml")
            ) {
                return analyzeUploadedSbom(Path.of(filePath), fileSeq);
            }

            throw new IllegalArgumentException("지원하지 않는 파일 형식입니다: " + originalName);
        } catch (Exception e) {
            throw new RuntimeException("분석 실패: " + e.getMessage(), e);
        }
    }

    // 단일 의존성 파일 분석.
    // 디스크에는 UUID 이름으로 저장돼 있어서 Syft가 파일 종류를 알 수 없다.
    // 그래서 임시 폴더에 Syft가 인식하는 원래 이름(dependencyFileName)으로 복사한 뒤 ZIP과 같은 흐름(Syft → 구성요소 저장 → Grype)을 탄다.
    private int analyzeDependencyFile(Path original, String dependencyFileName, Long fileSeq)
            throws IOException, InterruptedException {
        Path workDir = Files.createTempDirectory("sbom-dependency-");
        Path generatedSbom = null;
        try {
            Path target = workDir.resolve(dependencyFileName).normalize();
            if (!target.startsWith(workDir)) {
                throw new IllegalArgumentException("잘못된 파일 이름입니다: " + dependencyFileName);
            }
            Files.copy(original, target);

            generatedSbom = Files.createTempFile("syft-sbom-", ".json");
            runSyft(workDir, generatedSbom);
            saveComponents(generatedSbom.toString(), fileSeq);
            return runGrype(generatedSbom.toString(), fileSeq);
        } finally {
            if (generatedSbom != null) {
                Files.deleteIfExists(generatedSbom);
            }
            deleteDirectoryQuietly(workDir);
        }
    }

    // 업로드된 SBOM 파일 분석.
    // 구성요소 저장(saveComponents)은 CycloneDX JSON의 components 배열만 읽을 수 있으므로,
    // SPDX(JSON/tag-value)나 CycloneDX XML 등은 먼저 Syft로 CycloneDX JSON으로 변환한 뒤
    // 변환본으로 구성요소 저장과 Grype 스캔을 모두 수행한다.
    // 변환이 불가능한 형식이면 구성요소 없이 원본으로 Grype 스캔만 시도한다(Grype도 못 읽으면 FAILED).
    // YAML(.yaml/.yml)은 Syft/Grype가 못 읽으므로 먼저 같은 구조의 JSON으로 바꾼 뒤 위 흐름을 탄다.
    private int analyzeUploadedSbom(Path original, Long fileSeq) throws IOException, InterruptedException {
        if (!YamlSbomConverter.isYamlFile(original)) {
            return analyzeSbomFile(original, fileSeq);
        }

        Path yamlAsJson;
        try {
            yamlAsJson = YamlSbomConverter.convertToJson(original);
        } catch (IOException e) {
            throw new IllegalArgumentException("YAML 파일을 읽을 수 없습니다: " + e.getMessage(), e);
        }
        try {
            return analyzeSbomFile(yamlAsJson, fileSeq);
        } finally {
            Files.deleteIfExists(yamlAsJson);
        }
    }

    private int analyzeSbomFile(Path original, Long fileSeq) throws IOException, InterruptedException {
        if (isCycloneDxJson(original)) {
            saveComponents(original.toString(), fileSeq);
            return runGrype(original.toString(), fileSeq);
        }

        Path converted = convertToCycloneDxJson(original);
        if (converted == null) {
            System.err.println("[SBOM] CycloneDX JSON 변환 실패 - 구성요소 없이 취약점만 스캔: fileSeq=" + fileSeq);
            return runGrype(original.toString(), fileSeq);
        }

        try {
            saveComponents(converted.toString(), fileSeq);
            return runGrype(converted.toString(), fileSeq);
        } finally {
            Files.deleteIfExists(converted);
        }
    }

    // JSON으로 파싱되고 bomFormat이 "CycloneDX"이면 그대로 쓸 수 있는 CycloneDX JSON으로 본다.
    private boolean isCycloneDxJson(Path sbomPath) {
        try {
            JsonNode root = new ObjectMapper().readTree(sbomPath.toFile());
            return root != null && "CycloneDX".equalsIgnoreCase(root.path("bomFormat").asText(""));
        } catch (IOException e) {
            return false; // XML, YAML, SPDX tag-value 등 JSON이 아닌 형식
        }
    }

    // `syft convert`로 SBOM을 CycloneDX JSON으로 변환한다. 실패하면 null.
    private Path convertToCycloneDxJson(Path source) throws IOException, InterruptedException {
        Path output = Files.createTempFile("sbom-converted-", ".json");
        ProcessBuilder pb = new ProcessBuilder(
                "/usr/local/bin/syft",
                "convert",
                source.toString(),
                "-o",
                "cyclonedx-json=" + output
        );
        SyftRun run = runSyftProcess(pb);
        String log = run.log();
        int exitCode = run.exitCode();

        if (exitCode != 0 || Files.size(output) == 0) {
            System.err.println("[SBOM] syft convert 실패(exit=" + exitCode + "): " + log);
            Files.deleteIfExists(output);
            return null;
        }
        return output;
    }

    private void unzipSafely(Path zipPath, Path targetDir) throws IOException {
        int skipped = 0;
        try (ZipInputStream zis = new ZipInputStream(Files.newInputStream(zipPath))) {
            ZipEntry entry;
            while ((entry = zis.getNextEntry()) != null) {
                // 빌드 산출물 / 의존성 폴더( node_modules, target, .git 등 )는 통째로 스킵
                if (isInExcludedDir(entry.getName())) {
                    skipped++;
                    zis.closeEntry();
                    continue;
                }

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
        if (skipped > 0) {
            System.out.println("[unzip] 빌드/의존성 폴더 엔트리 " + skipped + "개 스킵: " + EXCLUDED_DIR_NAMES);
        }
    }

    // ZIP 엔트리 경로의 세그먼트 중 하나라도 EXCLUDED_DIR_NAMES에 해당하면 true.
    private boolean isInExcludedDir(String entryName) {
        if (entryName == null || entryName.isBlank()) {
            return false;
        }
        for (String segment : entryName.replace('\\', '/').split("/")) {
            if (EXCLUDED_DIR_NAMES.contains(segment)) {
                return true;
            }
        }
        return false;
    }

    private void runSyft(Path sourceDir, Path outputSbomPath) throws IOException, InterruptedException {
        ProcessBuilder pb = new ProcessBuilder(
                "/usr/local/bin/syft",
                sourceDir.toString(),
                "-o",
                "cyclonedx-json=" + outputSbomPath
        );
        SyftRun run = runSyftProcess(pb);
        if (run.exitCode() != 0) {
            throw new RuntimeException("Syft 실행 실패: " + run.log());
        }
    }

    // Syft 실행 시간 상한. Grype(10분)와 같은 기준 - 넘으면 강제 종료하고 실패로 처리한다.
    // (예전엔 출력을 끝까지 읽은 뒤 waitFor()만 해서, Syft가 멈추면 분석이 ANALYZING에서 영원히 안 끝났음)
    private static final long SYFT_TIMEOUT_MINUTES = 10;

    private record SyftRun(int exitCode, String log) {
    }

    // 출력은 파일로 받는다 - 파이프로 읽으면 읽는 동안 막혀서 타임아웃을 걸 수 없고, 버퍼가 차면 Syft도 멈춘다.
    private SyftRun runSyftProcess(ProcessBuilder pb) throws IOException, InterruptedException {
        Path logFile = Files.createTempFile("syft-log-", ".log");
        try {
            pb.redirectErrorStream(true);
            pb.redirectOutput(logFile.toFile());
            Process process = pb.start();
            if (!process.waitFor(SYFT_TIMEOUT_MINUTES, TimeUnit.MINUTES)) {
                process.destroyForcibly();
                return new SyftRun(-1, "Syft 실행 시간 초과(" + SYFT_TIMEOUT_MINUTES + "분)");
            }
            return new SyftRun(process.exitValue(), new String(Files.readAllBytes(logFile)));
        } finally {
            Files.deleteIfExists(logFile);
        }
    }

    private int runGrype(String sbomPath, Long fileSeq) throws IOException, InterruptedException {
        // Grype 실행 (JSON 형식으로 결과 받기) - DB 준비·재시도는 runGrypeScan이 담당
        String output = runGrypeScan(sbomPath);

        // 결과 JSON 파싱 (Leading zeroes 허용)
        ObjectMapper mapper = new ObjectMapper()
                .configure(com.fasterxml.jackson.core.JsonParser.Feature.ALLOW_NUMERIC_LEADING_ZEROS, true);
        JsonNode root = mapper.readTree(output);
        JsonNode matches = root.path("matches");

        // 각 취약점을 DB에 저장
        // Grype가 같은 CVE를 GHSA·NVD 기록으로 따로 매칭할 때가 있어서, 같은 취약점은 정보가 더 좋은 행 하나만 저장한다.
        Map<String, ScanResult> uniqueResults = new LinkedHashMap<>();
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
            result.setFixedVer(pickFixedVersion(vulnerability, result.getPkgVersion()));
            applyRiskScores(result, match); // CVSS(extractCvssScore 규칙)·버전·EPSS·KEV
            String key = ScanResultDedup.key(result);
            ScanResult current = uniqueResults.get(key);
            if (current == null || ScanResultDedup.isBetter(result, current)) {
                uniqueResults.put(key, result);
            }
        }

        scanResultRepository.saveAll(uniqueResults.values());
        return uniqueResults.size();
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

    // Grype 결과의 위험도 점수(CVSS·EPSS·KEV)를 ScanResult에 옮긴다. 값이 바뀌었으면 true.
    // CVSS 점수는 extractCvssScore 규칙(CVSS 3.x 이상 중 최고 점수)을 그대로 쓰고, 그 점수의 CVSS 버전을 같이 저장한다.
    // GHSA 등은 점수가 relatedVulnerabilities(NVD) 쪽에만 있는 경우가 있어서 둘 다 본다.
    // 모니터링 재검사에서 이미 저장된 결과의 점수를 채우거나 갱신할 때도 쓴다.
    private boolean applyRiskScores(ScanResult result, JsonNode match) {
        List<JsonNode> sources = new ArrayList<>();
        sources.add(match.path("vulnerability"));
        match.path("relatedVulnerabilities").forEach(sources::add);

        BigDecimal score = extractCvssScore(match);
        String version = null;
        double versionNum = -1;
        Double epss = null;
        boolean kev = false;

        for (JsonNode source : sources) {
            for (JsonNode cvss : source.path("cvss")) {
                // 고른 점수와 같은 점수를 가진 항목 중 가장 최신 CVSS 버전을 기록
                JsonNode scoreNode = cvss.path("metrics").path("baseScore");
                if (score == null || !scoreNode.isNumber()) {
                    continue;
                }
                BigDecimal entryScore = BigDecimal.valueOf(scoreNode.asDouble()).setScale(1, RoundingMode.HALF_UP);
                String entryVersion = cvss.path("version").asText("");
                double entryVersionNum = parseCvssVersion(entryVersion);
                if (entryScore.compareTo(score) == 0 && !entryVersion.isBlank() && entryVersionNum > versionNum) {
                    version = entryVersion;
                    versionNum = entryVersionNum;
                }
            }
            for (JsonNode e : source.path("epss")) {
                double value = e.path("epss").asDouble(-1);
                if (value >= 0 && (epss == null || value > epss)) {
                    epss = value;
                }
            }
            if (source.path("knownExploited").isArray() && source.path("knownExploited").size() > 0) {
                kev = true;
            }
        }

        String kevYn = kev ? "Y" : "N";
        boolean changed = !sameScore(result.getCvssScore(), score)
                || !Objects.equals(result.getCvssVersion(), version)
                || !Objects.equals(result.getEpssScore(), epss)
                || !Objects.equals(result.getKevYn(), kevYn);
        result.setCvssScore(score);
        result.setCvssVersion(version);
        result.setEpssScore(epss);
        result.setKevYn(kevYn);
        return changed;
    }

    // DB에서 읽은 DECIMAL은 소수 자릿수가 다를 수 있어서 equals 대신 compareTo로 비교
    private static boolean sameScore(BigDecimal a, BigDecimal b) {
        if (a == null || b == null) {
            return a == b;
        }
        return a.compareTo(b) == 0;
    }

    private static double parseCvssVersion(String version) {
        try {
            return Double.parseDouble(version);
        } catch (NumberFormatException e) {
            return 0;
        }
    }

    // Grype는 한 취약점에 계열별 수정 버전을 여러 개 줄 수 있다(예: PHP 8.2.35, 8.3.36, 8.4.27, 8.5.12).
    // 예전엔 첫 번째만 저장해서 PHP 8.3.30에게 "8.2.35 이상"(낮은 버전)을 안내하는 문제가 있었다.
    // 선택 규칙:
    //   1) 현재 버전과 같은 계열(major.minor)의 수정 버전이 있으면 그중 가장 낮은 것
    //   2) 없으면 현재 버전보다 높은 수정 버전 중 가장 낮은 것
    //   3) 그것도 없으면 첫 번째 값 (수정 버전이 없으면 빈 문자열)
    private String pickFixedVersion(JsonNode vulnerability, String currentVersion) {
        List<String> versions = new ArrayList<>();
        for (JsonNode node : vulnerability.path("fix").path("versions")) {
            String value = node.asText("").trim();
            if (!value.isEmpty()) versions.add(value);
        }
        if (versions.isEmpty()) return "";
        if (versions.size() == 1 || currentVersion == null || currentVersion.isBlank()) {
            return versions.get(0);
        }

        String currentBranch = majorMinor(currentVersion);
        String sameBranch = null;
        String nextHigher = null;
        for (String candidate : versions) {
            if (majorMinor(candidate).equals(currentBranch)
                    && (sameBranch == null || compareVersions(candidate, sameBranch) < 0)) {
                sameBranch = candidate;
            }
            if (compareVersions(candidate, currentVersion) > 0
                    && (nextHigher == null || compareVersions(candidate, nextHigher) < 0)) {
                nextHigher = candidate;
            }
        }
        if (sameBranch != null) return sameBranch;
        if (nextHigher != null) return nextHigher;
        return versions.get(0);
    }

    // "8.3.30" -> "8.3" (숫자가 아닌 문자가 나오면 거기까지만 본다)
    private String majorMinor(String version) {
        String[] parts = version.split("\\.");
        int major = parseVersionPart(parts.length > 0 ? parts[0] : "0");
        int minor = parseVersionPart(parts.length > 1 ? parts[1] : "0");
        return major + "." + minor;
    }

    // Grype 결과에서 CVSS 기본 점수를 뽑는다.
    // 점수는 CVSS 버전·출처(NVD, GitHub 등)마다 다를 수 있어서 규칙을 하나로 고정한다:
    //   1) 취약점 본문과 relatedVulnerabilities의 cvss 항목을 모두 모은다.
    //   2) CVSS 3.x 이상 항목이 있으면 그중 가장 높은 baseScore, 없으면 전체 중 가장 높은 baseScore.
    // 점수가 하나도 없으면 null (화면에서는 점수 없이 위험도 등급만 보여준다).
    private BigDecimal extractCvssScore(JsonNode match) {
        List<JsonNode> entries = new ArrayList<>();
        match.path("vulnerability").path("cvss").forEach(entries::add);
        for (JsonNode related : match.path("relatedVulnerabilities")) {
            related.path("cvss").forEach(entries::add);
        }

        double bestModern = -1;
        double bestAny = -1;
        for (JsonNode entry : entries) {
            JsonNode scoreNode = entry.path("metrics").path("baseScore");
            if (!scoreNode.isNumber()) continue;
            double score = scoreNode.asDouble();
            if (score < 0 || score > 10) continue;

            bestAny = Math.max(bestAny, score);
            String version = entry.path("version").asText("");
            if (!version.isEmpty() && !version.startsWith("2")) {
                bestModern = Math.max(bestModern, score);
            }
        }

        double chosen = bestModern >= 0 ? bestModern : bestAny;
        if (chosen < 0) return null;
        return BigDecimal.valueOf(chosen).setScale(1, RoundingMode.HALF_UP);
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

    // GithubPrService가 GitHub PR용 fix 버전 계산에도 그대로 재사용한다 (ZIP 다운로드와 동일한 계산).
    public Map<String, String> getBestFixVersions(Long fileSeq, Set<String> supportedTypes) {
        List<ScanResult> results = ScanResultDedup.dedupe(scanResultRepository.findByFileSeq(fileSeq));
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

    // pom.xml 패치 로직은 DependencyFixPatcher가 문자열 단위로 담당한다(GitHub PR 흐름과 공유).
    // 여기서는 파일을 읽어 넘기고, 결과가 있으면 다시 파일로 쓰는 I/O만 맡는다.
    private boolean updatePomFile(Path pomFile, Map<String, String> javaFixVersions) throws Exception {
        String xmlContent = Files.readString(pomFile);
        Optional<String> patched = dependencyFixPatcher.patchPomXml(xmlContent, javaFixVersions);
        patched.ifPresent(newXml -> {
            try {
                Files.writeString(pomFile, newXml);
            } catch (IOException e) {
                throw new RuntimeException("pom.xml 쓰기 실패: " + e.getMessage(), e);
            }
        });
        return patched.isPresent();
    }

    private int applyNpmFixes(Path sourceDir, Map<String, String> npmFixVersions) throws IOException {
        if (npmFixVersions.isEmpty()) {
            return 0;
        }

        ObjectMapper mapper = new ObjectMapper();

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

        // 얕은 순으로 정렬한 package.json 목록 (overrides는 가장 얕은 = 프로젝트 루트에만 넣는다)
        List<Path> packageJsonFiles = npmFiles.stream()
                .filter(p -> "package.json".equals(p.getFileName().toString()))
                .sorted(Comparator.comparingInt(Path::getNameCount))
                .toList();

        // 1) 모든 package.json에서 "직접 선언된" 의존성 이름을 수집
        Set<String> directDepNames = new HashSet<>();
        for (Path pj : packageJsonFiles) {
            JsonNode root = mapper.readTree(pj.toFile());
            if (root instanceof ObjectNode obj) {
                directDepNames.addAll(dependencyFixPatcher.collectDeclaredDependencyNames(obj));
            }
        }

        // 2) fix 대상을 "직접 의존성"과 "전이(숨은) 의존성"으로 분리
        Map<String, String> directFixes = new LinkedHashMap<>();
        Map<String, String> overrideFixes = new LinkedHashMap<>();
        for (Map.Entry<String, String> entry : npmFixVersions.entrySet()) {
            if (directDepNames.contains(entry.getKey())) {
                directFixes.put(entry.getKey(), entry.getValue());
            } else {
                overrideFixes.put(entry.getKey(), entry.getValue());
            }
        }

        Path overridesTarget = packageJsonFiles.isEmpty() ? null : packageJsonFiles.get(0);
        if (!overrideFixes.isEmpty()) {
            System.out.println("[fix] 전이 의존성은 overrides로 강제 고정: " + overrideFixes
                    + (overridesTarget != null ? " (" + overridesTarget.getFileName() + ")" : " (대상 package.json 없음 → 스킵)"));
        }

        int changedFiles = 0;
        for (Path npmFile : npmFiles) {
            JsonNode root = mapper.readTree(npmFile.toFile());
            if (!(root instanceof ObjectNode objectRoot)) {
                continue;
            }

            boolean changed;
            if ("package-lock.json".equals(npmFile.getFileName().toString())) {
                // 전이 의존성은 lockfile을 손대지 않는다(resolved/integrity가 깨짐).
                // overrides 반영은 사용자가 `npm install` 로 lockfile을 재생성하면 된다.
                changed = dependencyFixPatcher.updatePackageLockDirect(objectRoot, directFixes);
            } else {
                changed = dependencyFixPatcher.updateDeclaredDependencyVersions(objectRoot, directFixes);
                if (npmFile.equals(overridesTarget)) {
                    changed = dependencyFixPatcher.addOverrides(objectRoot, overrideFixes) || changed;
                }
            }

            if (changed) {
                mapper.writerWithDefaultPrettyPrinter().writeValue(npmFile.toFile(), objectRoot);
                changedFiles++;
            }
        }

        return changedFiles;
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
            return "package.json의 dependencies에 " + pkgName + "이 있으면 " + fixedVer
                    + " 이상으로 올리고, 직접 의존성이 아니면(전이 의존성) overrides에 \""
                    + pkgName + "\": \"" + fixedVer + "\" 를 추가한 뒤 npm install 하세요.";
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

    // 기본: 매일 오전 9시. 로컬 테스트 때는 환경변수 APP_MONITOR_CRON으로 바꿀 수 있다 (예: "0 * * * * *" = 매분)
    @Scheduled(cron = "${app.monitor.cron:0 0 9 * * *}")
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

        // 재검사도 처음 분석할 때와 같은 방식으로 Grype에 넣을 SBOM을 준비한다.
        // (예전엔 ZIP이 아니면 원본을 그대로 Grype에 넣어서 YAML SBOM·의존성 파일은 매번 실패했음)
        List<Path> tempPaths = new ArrayList<>();
        try {
            String grypeTarget = prepareMonitoringScanTarget(filePath, sbomFile.getFileNm(), tempPaths).toString();

            List<ScanResult> existingResults = scanResultRepository.findByFileSeq(sbomFile.getFileSeq());

            // Grype 재실행 → 새 취약점은 newResults로, 이미 있는 취약점은 점수(CVSS·EPSS·KEV)만 갱신
            List<ScanResult> updatedResults = new ArrayList<>();
            List<ScanResult> newResults = runGrypeForMonitoring(
                    grypeTarget, sbomFile.getFileSeq(), existingResults, updatedResults);

            if (!updatedResults.isEmpty()) {
                // 점수 갱신은 알림 대상이 아님 (예전 기록에 점수 채우기 / EPSS·KEV 변화 반영)
                scanResultRepository.saveAll(updatedResults);
                System.out.println("[모니터링] fileSeq=" + sbomFile.getFileSeq() + " 점수 갱신 " + updatedResults.size() + "건");
            }

            if (!newResults.isEmpty()) {
                scanResultRepository.saveAll(newResults);
                sendMonitoringAlert(sbomFile, newResults);
                System.out.println("[모니터링] fileSeq=" + sbomFile.getFileSeq() + " 새 취약점 " + newResults.size() + "개");
            }
        } finally {
            for (Path temp : tempPaths) {
                if (Files.isDirectory(temp)) {
                    deleteDirectoryQuietly(temp);
                } else {
                    Files.deleteIfExists(temp);
                }
            }
        }
    }

    // 모니터링 재검사용 Grype 입력(SBOM) 준비. 만든 임시 파일/폴더는 tempPaths에 담아서 호출한 쪽이 지운다.
    // - ZIP: 압축 해제 → Syft로 SBOM 생성
    // - 의존성 파일(lock 파일, pom.xml, .jar 등): 임시 폴더에 원래 이름으로 복사 → Syft로 SBOM 생성
    // - YAML SBOM: Syft/Grype가 못 읽으므로 같은 구조의 JSON으로 변환
    // - 그 외 SBOM(JSON/XML/SPDX tag-value): Grype가 직접 읽음
    // 판별은 analyzeFile과 같은 순서(ZIP → 의존성 파일 → SBOM). pnpm-lock.yaml이 YAML SBOM으로 잘못 가지 않도록 의존성 파일을 먼저 본다.
    private Path prepareMonitoringScanTarget(String filePath, String originalName, List<Path> tempPaths)
            throws IOException, InterruptedException {
        String lowerName = originalName == null ? "" : originalName.toLowerCase();
        Path source = Path.of(filePath);

        if (lowerName.endsWith(".zip")) {
            Path extractDir = Files.createTempDirectory("sbom-monitor-");
            tempPaths.add(extractDir);
            unzipSafely(source, extractDir);
            Path generated = Files.createTempFile("syft-monitor-", ".json");
            tempPaths.add(generated);
            runSyft(extractDir, generated);
            return generated;
        }

        String dependencyFileName = DependencyFileDetector.canonicalName(originalName);
        if (dependencyFileName != null) {
            Path workDir = Files.createTempDirectory("sbom-monitor-dependency-");
            tempPaths.add(workDir);
            Path target = workDir.resolve(dependencyFileName).normalize();
            if (!target.startsWith(workDir)) {
                throw new IllegalArgumentException("잘못된 파일 이름입니다: " + dependencyFileName);
            }
            Files.copy(source, target);
            Path generated = Files.createTempFile("syft-monitor-", ".json");
            tempPaths.add(generated);
            runSyft(workDir, generated);
            return generated;
        }

        if (lowerName.endsWith(".yaml") || lowerName.endsWith(".yml")) {
            Path yamlAsJson = YamlSbomConverter.convertToJson(source);
            tempPaths.add(yamlAsJson);
            return yamlAsJson;
        }

        return source;
    }

    // updatedOut: 이미 저장된 취약점 중 점수가 바뀐(또는 처음 채워진) 것을 담아서 돌려준다.
    private List<ScanResult> runGrypeForMonitoring(String sbomPath, Long fileSeq, List<ScanResult> existingResults,
                                                   List<ScanResult> updatedOut) throws Exception {
        Set<String> existingIds = existingResults.stream()
                .map(ScanResult::getVulnId)
                .filter(id -> id != null && !id.isBlank())
                .collect(Collectors.toSet());
        // 같은 CVE가 여러 패키지에 걸릴 수 있어서 패키지까지 포함한 키로 기존 행을 찾는다.
        Map<String, List<ScanResult>> existingByVulnId = existingResults.stream()
                .filter(r -> r.getVulnId() != null && !r.getVulnId().isBlank())
                .collect(Collectors.groupingBy(ScanResult::getVulnId));

        // 예전엔 종료 코드를 안 보고 결과를 파싱해서, 실패하면 JSON 파싱 오류로만 보였다.
        String output = runGrypeScan(sbomPath);

        ObjectMapper mapper = new ObjectMapper()
                .configure(com.fasterxml.jackson.core.JsonParser.Feature.ALLOW_NUMERIC_LEADING_ZEROS, true);
        JsonNode root = mapper.readTree(output);
        JsonNode matches = root.path("matches");

        // 이미 저장된 취약점의 키 (CVE 번호 + 패키지 + 버전) — GHSA/CVE처럼 ID만 다른 같은 취약점을 새 취약점으로 착각하지 않게
        Set<String> existingKeys = existingResults.stream()
                .map(ScanResultDedup::key)
                .collect(Collectors.toSet());
        Map<String, ScanResult> newByKey = new LinkedHashMap<>();

        for (JsonNode match : matches) {
            JsonNode vulnerability = match.path("vulnerability");
            String vulnId = vulnerability.path("id").asText("");
            if (existingIds.contains(vulnId)) {
                // 이미 알고 있는 취약점 → 새 알림은 안 보내고 점수만 갱신
                String pkgName = match.path("artifact").path("name").asText();
                String pkgVersion = match.path("artifact").path("version").asText();
                for (ScanResult known : existingByVulnId.getOrDefault(vulnId, List.of())) {
                    boolean samePackage = Objects.equals(known.getPkgName(), pkgName)
                            && Objects.equals(known.getPkgVersion(), pkgVersion);
                    if (samePackage && applyRiskScores(known, match) && !updatedOut.contains(known)) {
                        updatedOut.add(known);
                    }
                }
                continue;
            }

            ScanResult result = new ScanResult();
            result.setFileSeq(fileSeq);
            result.setVulnId(vulnId);
            result.setCveId(findCveId(match));
            result.setSource(vulnerability.path("dataSource").asText(""));
            result.setPkgName(match.path("artifact").path("name").asText());
            result.setPkgType(match.path("artifact").path("type").asText(""));
            result.setPkgVersion(match.path("artifact").path("version").asText());
            result.setSeverity(vulnerability.path("severity").asText());
            result.setFixedVer(pickFixedVersion(vulnerability, result.getPkgVersion()));
            applyRiskScores(result, match); // CVSS(extractCvssScore 규칙)·버전·EPSS·KEV
            String key = ScanResultDedup.key(result);
            if (existingKeys.contains(key)) {
                continue; // 이미 알고 있는 취약점이 다른 ID(GHSA 등)로 다시 잡힌 것
            }
            ScanResult current = newByKey.get(key);
            if (current == null || ScanResultDedup.isBetter(result, current)) {
                newByKey.put(key, result);
            }
        }
        return new ArrayList<>(newByKey.values());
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
