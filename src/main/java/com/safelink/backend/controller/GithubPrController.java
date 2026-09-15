package com.safelink.backend.controller;

import com.safelink.backend.dto.ApiResponse;
import com.safelink.backend.dto.GithubPrRequest;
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
}
