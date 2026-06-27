package com.safelink.backend.controller;

import com.safelink.backend.dto.ApiResponse;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.Parameter;
import io.swagger.v3.oas.annotations.tags.Tag;
import com.safelink.backend.service.SbomFileService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.core.io.FileSystemResource;
import org.springframework.core.io.Resource;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;
import java.nio.file.Path;

@CrossOrigin(origins = "*", allowedHeaders = "*")
@RestController
@RequestMapping("/api")
@Tag(name = "SBOM 분석", description = "파일 업로드, 분석 상태, 분석 결과, 대시보드 API")
public class SbomFileController {

    @Autowired
    private SbomFileService sbomFileService;

    @Operation(summary = "SBOM/ZIP 파일 업로드", description = "파일을 저장한 뒤 백그라운드에서 Syft 구성요소 추출과 Grype 취약점 분석을 시작합니다.")
    @PostMapping("/upload")
    public ApiResponse uploadFile(
            @Parameter(description = "분석할 SBOM 또는 프로젝트 ZIP 파일") @RequestParam("file") MultipartFile file,
            @Parameter(description = "회원 번호") @RequestParam("membSeq") Long membSeq) {
        return sbomFileService.uploadFile(file, membSeq);
    }
    @Operation(summary = "분석 히스토리 조회", description = "업로드된 파일 목록과 구성요소/취약점 요약을 최신순으로 조회합니다.")
    @GetMapping("/files")
    public ApiResponse getFiles(@Parameter(description = "회원 번호") @RequestParam(required = false) Long membSeq) {
        return sbomFileService.getFiles(membSeq);
    }

    @Operation(summary = "대시보드 요약 조회", description = "전체 분석 수, 구성요소 수, 취약점 분포, 최근 분석과 위험 파일 TOP 목록을 조회합니다.")
    @GetMapping("/dashboard/summary")
    public ApiResponse getDashboardSummary(@Parameter(description = "회원 번호") @RequestParam(required = false) Long membSeq) {
        return sbomFileService.getDashboardSummary(membSeq);
    }
    @Operation(summary = "취약점 결과 조회", description = "특정 파일에서 발견된 취약점 목록을 조회합니다.")
    @GetMapping("/files/{fileSeq}/scan-results")
    public ApiResponse getScanResults(@Parameter(description = "파일 번호") @PathVariable Long fileSeq) {
        return sbomFileService.getScanResults(fileSeq);
    }

    @Operation(summary = "분석 상태 조회", description = "백그라운드 분석 진행 상태와 현재 저장된 구성요소/취약점 개수를 조회합니다.")
    @GetMapping("/files/{fileSeq}/status")
    public ApiResponse getFileStatus(@Parameter(description = "파일 번호") @PathVariable Long fileSeq) {
        return sbomFileService.getFileStatus(fileSeq);
    }

    @Operation(summary = "구성요소 목록 조회", description = "Syft로 식별한 패키지명, 버전, 타입, 라이선스 정보를 조회합니다.")
    @GetMapping("/files/{fileSeq}/components")
    public ApiResponse getComponents(@Parameter(description = "파일 번호") @PathVariable Long fileSeq) {
        return sbomFileService.getComponents(fileSeq);
    }

    @Operation(summary = "자동 수정안 조회", description = "취약점 결과를 기반으로 자동 수정 가능 항목과 수동 확인 필요 항목을 분리해 조회합니다.")
    @GetMapping("/files/{fileSeq}/fix-plan")
    public ApiResponse getFixPlan(@Parameter(description = "파일 번호") @PathVariable Long fileSeq) {
        return sbomFileService.getFixPlan(fileSeq);
    }

    @Operation(summary = "정책 판정 조회", description = "취약점 심각도, 금지 패키지, 라이선스 정책을 기준으로 배포 가능 여부를 판정합니다.")
    @GetMapping("/files/{fileSeq}/policy-result")
    public ApiResponse getPolicyResult(@Parameter(description = "파일 번호") @PathVariable Long fileSeq) {
        return sbomFileService.getPolicyResult(fileSeq);
    }

    @Operation(summary = "수정 ZIP 다운로드", description = "package.json, package-lock.json, pom.xml 등 자동 수정 가능한 의존성 버전을 반영한 ZIP 파일을 다운로드합니다.")
    @GetMapping("/files/{fileSeq}/fixed-zip")
    public ResponseEntity<Resource> downloadFixedZip(@Parameter(description = "파일 번호") @PathVariable Long fileSeq) {
        Path fixedZipPath = sbomFileService.createFixedZip(fileSeq);
        Resource resource = new FileSystemResource(fixedZipPath);

        return ResponseEntity.ok()
                .contentType(MediaType.APPLICATION_OCTET_STREAM)
                .header(
                        HttpHeaders.CONTENT_DISPOSITION,
                        "attachment; filename=\"" + fixedZipPath.getFileName() + "\""
                )
                .body(resource);
    }
}
