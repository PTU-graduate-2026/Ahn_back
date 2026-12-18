package com.safelink.backend.controller;

import com.safelink.backend.config.ApiTokenInterceptor;
import com.safelink.backend.dto.ApiResponse;
import com.safelink.backend.entity.SbomFile;
import com.safelink.backend.service.ApiTokenService;
import com.safelink.backend.service.SbomFileService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.Parameter;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * CI 파이프라인 연동.
 *  - /api/tokens  : 로그인한 회원이 CI용 토큰을 발급/조회/삭제 (세션 인증)
 *  - /api/ci/**   : 토큰으로 업로드하고 정책 판정을 받아간다 (Bearer 토큰 인증)
 */
@RestController
@RequestMapping("/api")
@Tag(name = "CI 연동", description = "API 토큰 발급, CI에서 분석 요청 및 정책 판정 조회")
public class CiController {

    @Autowired
    private ApiTokenService apiTokenService;

    @Autowired
    private SbomFileService sbomFileService;

    private Long sessionMembSeq(HttpSession session) {
        Object membSeq = session.getAttribute("membSeq");
        if (membSeq == null) {
            throw new IllegalStateException("세션에 회원 정보가 없습니다.");
        }
        return ((Number) membSeq).longValue();
    }

    private Long ciMembSeq(HttpServletRequest request) {
        return (Long) request.getAttribute(ApiTokenInterceptor.MEMB_SEQ_ATTRIBUTE);
    }

    // ---- 토큰 관리 (세션 인증) ----

    @Operation(summary = "CI용 API 토큰 발급", description = "토큰 원문은 이 응답에서 한 번만 보여줍니다. 분실하면 새로 발급하세요.")
    @PostMapping("/tokens")
    public ApiResponse issueToken(@RequestBody Map<String, String> body, HttpSession session) {
        return new ApiResponse(true, "토큰이 발급되었습니다. 지금만 확인할 수 있으니 안전한 곳에 저장하세요.",
                apiTokenService.issue(sessionMembSeq(session), body.get("name")));
    }

    @Operation(summary = "내 API 토큰 목록")
    @GetMapping("/tokens")
    public ApiResponse listTokens(HttpSession session) {
        return new ApiResponse(true, "토큰 목록 조회 성공", apiTokenService.list(sessionMembSeq(session)));
    }

    @Operation(summary = "API 토큰 삭제")
    @DeleteMapping("/tokens/{tokenSeq}")
    public ApiResponse revokeToken(@PathVariable Long tokenSeq, HttpSession session) {
        apiTokenService.revoke(sessionMembSeq(session), tokenSeq);
        return new ApiResponse(true, "토큰이 삭제되었습니다.");
    }

    // ---- CI 호출 (토큰 인증) ----

    @Operation(summary = "CI: 분석 요청", description = "SBOM/의존성 파일/ZIP을 올리고 fileSeq를 받습니다. 분석은 백그라운드로 진행됩니다.")
    @PostMapping("/ci/scan")
    public ApiResponse ciScan(@Parameter(description = "분석할 파일") @RequestParam("file") MultipartFile file,
                              HttpServletRequest request) {
        return sbomFileService.uploadFile(file, ciMembSeq(request));
    }

    @Operation(summary = "CI: 분석 상태 및 정책 판정 조회",
            description = "status가 DONE이 되면 decision(PASS/REVIEW/BLOCK/NONE)을 확인합니다. 분석 중이면 PENDING, 실패하면 FAILED.")
    @GetMapping("/ci/scan/{fileSeq}")
    public ApiResponse ciResult(@Parameter(description = "파일 번호") @PathVariable Long fileSeq,
                                HttpServletRequest request) {
        Long membSeq = ciMembSeq(request);
        SbomFile file = sbomFileService.requireOwnedFile(fileSeq, membSeq);

        String raw = file.getStatus() == null ? "" : file.getStatus();
        String status = "ANALYZING".equalsIgnoreCase(raw) ? "PENDING"
                : "FAILED".equalsIgnoreCase(raw) ? "FAILED" : "DONE";

        Map<String, Object> data = new LinkedHashMap<>();
        data.put("fileSeq", fileSeq);
        data.put("status", status);
        if ("DONE".equals(status)) {
            ApiResponse policy = sbomFileService.getPolicyResult(fileSeq, membSeq);
            if (policy.getData() instanceof Map) {
                data.putAll(castMap((Map<?, ?>) policy.getData()));
            }
        }
        return new ApiResponse(true, "CI 판정 조회 성공", data);
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> castMap(Map<?, ?> map) {
        return (Map<String, Object>) map;
    }
}
