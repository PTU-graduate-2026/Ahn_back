package com.safelink.backend.dto;

import lombok.Getter;
import lombok.Setter;

// GitHub PAT는 이 DTO에 절대 넣지 않는다 - X-GitHub-Token 헤더로만 받는다.
// (요청이 끝나면 버려지는 값이라, 바디에 안 담아야 에러 로그 등에 실수로라도 섞일 여지가 없다)
@Getter
@Setter
public class GithubPrRequest {
    private String repoFullName; // "owner/repo"
}
