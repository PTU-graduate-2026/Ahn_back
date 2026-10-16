package com.safelink.backend.controller;

import com.safelink.backend.dto.ApiResponse;
import com.safelink.backend.dto.GithubAnalyzeRequest;
import com.safelink.backend.dto.GithubPrRequest;
import com.safelink.backend.service.GithubAnalyzeService;
import com.safelink.backend.service.GithubPrService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.Parameter;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpSession;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api")
@Tag(name = "GitHub 자동 수정 PR", description = "자동 수정안을 GitHub 저장소에 브랜치+커밋+PR로 반영합니다.")
public class GithubPrController {

    @Autowired
    private GithubPrService githubPrService;

    @Autowired
    private GithubAnalyzeService githubAnalyzeService;

    // 세션에 로그인 시 저장해둔 membSeq를 꺼낸다. (/api/** 는 AuthInterceptor가 이미 로그인 여부를 검증)
    private Long requireMembSeq(HttpSession session) {
        Object membSeq = session.getAttribute("membSeq");
        if (membSeq == null) {
            throw new IllegalStateException("세션에 회원 정보가 없습니다.");
        }
        return ((Number) membSeq).longValue();
    }

    @Operation(
            summary = "GitHub 저장소 목록 조회",
            description = "요청 헤더로 받은 GitHub PAT로 사용자의 저장소 목록을 조회합니다. " +
                    "이 토큰은 이 요청을 처리하는 동안에만 메모리에서 사용되고 서버에 저장되지 않습니다."
    )
    @GetMapping("/github/repos")
    public ApiResponse getGithubRepos(
            @Parameter(description = "GitHub Personal Access Token") @RequestHeader("X-GitHub-Token") String githubToken,
            HttpSession session
    ) {
        requireMembSeq(session); // 로그인한 사용자만 이 서버를 통해 GitHub API를 호출할 수 있게 한다.
        return githubPrService.listRepos(githubToken);
    }

    @Operation(
            summary = "GitHub PR로 자동 수정 올리기",
            description = "자동 수정 계산 결과(ZIP 다운로드와 동일)를 선택한 저장소에 브랜치+커밋으로 올리고 PR을 생성합니다."
    )
    @PostMapping("/files/{fileSeq}/github-pr")
    public ApiResponse createGithubPr(
            @Parameter(description = "파일 번호") @PathVariable Long fileSeq,
            @Parameter(description = "GitHub Personal Access Token") @RequestHeader("X-GitHub-Token") String githubToken,
            @RequestBody GithubPrRequest request,
            HttpSession session
    ) {
        Long membSeq = requireMembSeq(session);
        return githubPrService.createPr(fileSeq, membSeq, githubToken, request.getRepoFullName());
    }

    @Operation(
            summary = "GitHub 저장소 가져와서 분석",
            description = "선택한 저장소의 기본 브랜치 최신 커밋을 내려받아 분석을 시작합니다. " +
                    "분석 기록에 저장소·브랜치·커밋이 남아, 이후 PR은 이 저장소로만 만들어집니다."
    )
    @PostMapping("/github/analyze")
    public ApiResponse analyzeGithubRepo(
            @Parameter(description = "GitHub Personal Access Token") @RequestHeader("X-GitHub-Token") String githubToken,
            @RequestBody GithubAnalyzeRequest request,
            HttpSession session
    ) {
        Long membSeq = requireMembSeq(session);
        return githubAnalyzeService.analyzeRepository(membSeq, githubToken, request.getRepoFullName());
    }

    @Operation(
            summary = "GitHub 저장소 다시 분석",
            description = "GitHub에서 가져온 분석 기록의 저장소를 현재 최신 커밋 기준으로 다시 분석합니다. " +
                    "새 분석 기록이 만들어지고 기존 기록과 연결되어 수정 전/후를 비교할 수 있습니다."
    )
    @PostMapping("/files/{fileSeq}/github-reanalyze")
    public ApiResponse reanalyzeGithubRepo(
            @Parameter(description = "파일 번호") @PathVariable Long fileSeq,
            @Parameter(description = "GitHub Personal Access Token") @RequestHeader("X-GitHub-Token") String githubToken,
            HttpSession session
    ) {
        Long membSeq = requireMembSeq(session);
        return githubAnalyzeService.reanalyze(membSeq, githubToken, fileSeq);
    }
}
