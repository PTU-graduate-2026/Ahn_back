package com.safelink.backend.dto;

import lombok.Getter;
import lombok.Setter;

// GitHub 저장소를 직접 가져와 분석할 때의 요청 바디.
// GitHub PAT는 여기 넣지 않는다 - GithubPrRequest와 마찬가지로 X-GitHub-Token 헤더로만 받는다.
@Getter
@Setter
public class GithubAnalyzeRequest {
    private String repoFullName; // "owner/repo"
}
