package com.safelink.backend.controller;

import com.safelink.backend.dto.ApiResponse;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.Parameter;
import io.swagger.v3.oas.annotations.tags.Tag;
import com.safelink.backend.service.ReportMailService;
import com.safelink.backend.service.SbomFileDeleteService;
import com.safelink.backend.service.SbomFileService;
import jakarta.servlet.http.HttpSession;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.core.io.InputStreamResource;
import org.springframework.core.io.Resource;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;

@RestController
@RequestMapping("/api")
@Tag(name = "SBOM 분석", description = "파일 업로드, 분석 상태, 분석 결과, 대시보드 API")
public class SbomFileController {

    @Autowired
    private SbomFileService sbomFileService;

    @Autowired
    private SbomFileDeleteService sbomFileDeleteService;

    @Autowired
    private ReportMailService reportMailService;

    // 세션에 로그인 시 저장해둔 membSeq를 꺼낸다.
    // /api/** 요청은 AuthInterceptor가 이미 세션 존재를 검증했으므로 여기선 null이 아니어야 정상이다.
    private Long requireMembSeq(HttpSession session) {
        Object membSeq = session.getAttribute("membSeq");
        if (membSeq == null) {
            throw new IllegalStateException("세션에 회원 정보가 없습니다.");
        }
        return ((Number) membSeq).longValue();
    }

    @Operation(summary = "SBOM/ZIP 파일 업로드", description = "파일을 저장한 뒤 백그라운드에서 Syft 구성요소 추출과 Grype 취약점 분석을 시작합니다.")
    @PostMapping("/upload")
    public ApiResponse uploadFile(
            @Parameter(description = "분석할 SBOM 또는 프로젝트 ZIP 파일") @RequestParam("file") MultipartFile file,
            HttpSession session) {
        // membSeq는 더 이상 클라이언트가 보낸 값을 믿지 않고 세션에서만 가져온다.
        return sbomFileService.uploadFile(file, requireMembSeq(session));
    }
    @Operation(summary = "분석 히스토리 조회", description = "업로드된 파일 목록과 구성요소/취약점 요약을 최신순으로 조회합니다.")
    @GetMapping("/files")
    public ApiResponse getFiles(HttpSession session) {
        return sbomFileService.getFiles(requireMembSeq(session));
    }

    @Operation(summary = "분석 기록 삭제", description = "본인 파일의 취약점 결과, 구성요소, 파일 정보와 업로드 원본을 삭제합니다. 분석 중인 파일은 삭제할 수 없습니다.")
    @DeleteMapping("/files/{fileSeq}")
    public ApiResponse deleteFile(@Parameter(description = "파일 번호") @PathVariable Long fileSeq, HttpSession session) {
        return sbomFileDeleteService.deleteFile(fileSeq, requireMembSeq(session));
    }

    @Operation(summary = "대시보드 요약 조회", description = "전체 분석 수, 구성요소 수, 취약점 분포, 최근 분석과 위험 파일 TOP 목록을 조회합니다.")
    @GetMapping("/dashboard/summary")
    public ApiResponse getDashboardSummary(HttpSession session) {
        return sbomFileService.getDashboardSummary(requireMembSeq(session));
    }
    @Operation(summary = "취약점 결과 조회", description = "특정 파일에서 발견된 취약점 목록을 조회합니다.")
    @GetMapping("/files/{fileSeq}/scan-results")
    public ApiResponse getScanResults(@Parameter(description = "파일 번호") @PathVariable Long fileSeq, HttpSession session) {
        return sbomFileService.getScanResults(fileSeq, requireMembSeq(session));
    }

    @Operation(summary = "분석 상태 조회", description = "백그라운드 분석 진행 상태와 현재 저장된 구성요소/취약점 개수를 조회합니다.")
    @GetMapping("/files/{fileSeq}/status")
    public ApiResponse getFileStatus(@Parameter(description = "파일 번호") @PathVariable Long fileSeq, HttpSession session) {
        return sbomFileService.getFileStatus(fileSeq, requireMembSeq(session));
    }

    @Operation(summary = "구성요소 목록 조회", description = "Syft로 식별한 패키지명, 버전, 타입, 라이선스 정보를 조회합니다.")
    @GetMapping("/files/{fileSeq}/components")
    public ApiResponse getComponents(@Parameter(description = "파일 번호") @PathVariable Long fileSeq, HttpSession session) {
        return sbomFileService.getComponents(fileSeq, requireMembSeq(session));
    }

    @Operation(summary = "자동 수정안 조회", description = "취약점 결과를 기반으로 자동 수정 가능 항목과 수동 확인 필요 항목을 분리해 조회합니다.")
    @GetMapping("/files/{fileSeq}/fix-plan")
    public ApiResponse getFixPlan(@Parameter(description = "파일 번호") @PathVariable Long fileSeq, HttpSession session) {
        return sbomFileService.getFixPlan(fileSeq, requireMembSeq(session));
    }

    @Operation(summary = "정책 판정 조회", description = "취약점 심각도, 금지 패키지, 라이선스 정책을 기준으로 배포 가능 여부를 판정합니다.")
    @GetMapping("/files/{fileSeq}/policy-result")
    public ApiResponse getPolicyResult(@Parameter(description = "파일 번호") @PathVariable Long fileSeq, HttpSession session) {
        return sbomFileService.getPolicyResult(fileSeq, requireMembSeq(session));
    }

    @Operation(summary = "분석 결과 메일 보내기", description = "프론트에서 만든 PDF 보고서를 첨부해 로그인한 본인 이메일로 보냅니다. 회원당 1분에 한 번만 보낼 수 있습니다.")
    @PostMapping("/files/{fileSeq}/report-mail")
    public ApiResponse sendReportMail(
            @Parameter(description = "파일 번호") @PathVariable Long fileSeq,
            @Parameter(description = "첨부할 PDF 보고서") @RequestParam("report") MultipartFile report,
            HttpSession session) {
        return reportMailService.sendReportMail(fileSeq, requireMembSeq(session), report);
    }

    @Operation(summary = "수정 ZIP 다운로드", description = "package.json, package-lock.json, pom.xml 등 자동 수정 가능한 의존성 버전을 반영한 ZIP 파일을 다운로드합니다.")
    @GetMapping("/files/{fileSeq}/fixed-zip")
    public ResponseEntity<Resource> downloadFixedZip(@Parameter(description = "파일 번호") @PathVariable Long fileSeq, HttpSession session) {
        Path fixedZipPath = sbomFileService.createFixedZip(fileSeq, requireMembSeq(session));
        // 결과 ZIP은 임시 파일이라 응답을 다 보낸 뒤 지운다.
        // DELETE_ON_CLOSE: 스프링이 응답 스트림을 다 쓰고(또는 중간에 끊겨도) 닫을 때 파일이 삭제됨
        long size;
        InputStream zipStream;
        try {
            size = Files.size(fixedZipPath);
            zipStream = Files.newInputStream(fixedZipPath, StandardOpenOption.DELETE_ON_CLOSE);
        } catch (IOException e) {
            throw new RuntimeException("수정된 ZIP을 읽지 못했습니다.", e);
        }
        Resource resource = new InputStreamResource(zipStream);

        return ResponseEntity.ok()
                .contentType(MediaType.APPLICATION_OCTET_STREAM)
                .contentLength(size)
                .header(
                        HttpHeaders.CONTENT_DISPOSITION,
                        "attachment; filename=\"" + fixedZipPath.getFileName() + "\""
                )
                .body(resource);
    }
}
