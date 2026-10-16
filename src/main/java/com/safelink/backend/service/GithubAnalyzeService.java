package com.safelink.backend.service;

import com.safelink.backend.dto.ApiResponse;
import com.safelink.backend.dto.GithubRepoDto;
import com.safelink.backend.entity.SbomFile;
import com.safelink.backend.exception.GithubApiException;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

// GitHub 저장소를 직접 가져와 분석하는 서비스.
// ZIP을 따로 내려받아 올리지 않아도 되고, 분석 기록에 출처(저장소·브랜치·커밋)가 남기 때문에
// 이후 PR은 항상 "분석한 그 저장소"로만 만들어진다 (분석 파일과 PR 저장소가 어긋나는 문제 방지).
// GitHub PAT는 GithubPrService와 똑같이 이 요청 동안에만 쓰고 저장하지 않는다.
@Service
public class GithubAnalyzeService {

    // 저장소 압축 파일 최대 크기. node_modules 등은 분석 단계에서 걸러지지만,
    // 내려받는 단계에서 서버 메모리/디스크를 지키기 위한 상한이다.
    private static final long MAX_REPO_ZIP_BYTES = 100L * 1024 * 1024;

    @Autowired
    private GithubClient githubClient;

    @Autowired
    private SbomFileService sbomFileService;

    // 처음 분석: 저장소의 기본 브랜치 최신 커밋을 가져와 분석한다.
    public ApiResponse analyzeRepository(Long membSeq, String token, String repoFullName) {
        requireToken(token);
        if (repoFullName == null || repoFullName.isBlank()) {
            throw new GithubApiException("저장소를 선택해주세요.");
        }
        GithubRepoDto repo = githubClient.getRepo(token, repoFullName.trim());
        String branch = repo.getDefaultBranch();
        return startAnalysis(membSeq, token, repo.getFullName(), branch, null);
    }

    // 다시 분석: 기존 분석 기록에 저장된 저장소·브랜치의 "현재" 최신 커밋을 가져와 새 분석 기록을 만든다.
    // 기존 기록은 그대로 두고 새 기록의 prevFileSeq로 연결해서 수정 전/후를 비교할 수 있게 한다.
    public ApiResponse reanalyze(Long membSeq, String token, Long fileSeq) {
        requireToken(token);
        SbomFile previous = sbomFileService.requireOwnedFile(fileSeq, membSeq);
        if (!"GITHUB".equals(previous.getSourceType()) || previous.getRepoFullName() == null) {
            throw new GithubApiException("GitHub 저장소에서 가져온 분석만 다시 분석할 수 있습니다. 파일 업로드 분석은 새로 업로드해주세요.");
        }
        if ("ANALYZING".equalsIgnoreCase(previous.getStatus())) {
            throw new GithubApiException("아직 분석 중입니다. 분석이 끝난 뒤 다시 시도해주세요.");
        }
        String branch = previous.getRepoBranch() != null
                ? previous.getRepoBranch()
                : githubClient.getRepo(token, previous.getRepoFullName()).getDefaultBranch();
        return startAnalysis(membSeq, token, previous.getRepoFullName(), branch, previous.getFileSeq());
    }

    private ApiResponse startAnalysis(Long membSeq, String token, String repoFullName, String branch, Long prevFileSeq) {
        // 브랜치 이름이 아니라 커밋 SHA로 내려받는다 - 조회 시점과 다운로드 시점 사이에 새 커밋이 와도
        // 기록된 SHA와 실제 분석한 코드가 항상 일치하게 하기 위함.
        String commitSha = githubClient.getBranchHeadSha(token, repoFullName, branch);
        byte[] zipBytes = githubClient.downloadZipball(token, repoFullName, commitSha, MAX_REPO_ZIP_BYTES);
        return sbomFileService.startRepositoryAnalysis(membSeq, zipBytes, repoFullName, branch, commitSha, prevFileSeq);
    }

    private void requireToken(String token) {
        if (token == null || token.isBlank()) {
            throw new GithubApiException("GitHub 토큰이 필요합니다.");
        }
    }
}
