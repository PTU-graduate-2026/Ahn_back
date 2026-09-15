package com.safelink.backend.dto;

import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

// 저장소 선택 화면에 필요한 정보만 담는다. (PAT는 절대 포함하지 않는다)
@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
public class GithubRepoDto {
    private String fullName;      // "owner/repo"
    private String name;
    private String ownerLogin;
    // 필드명을 "isXxx"로 하지 않는다 - Lombok(isXxx 게터) + Jackson 조합에서
    // JSON 키가 "isPrivate"가 아니라 "private"로 바뀌는 경우가 있어 프론트와 이름이 어긋나기 쉽다.
    private boolean repoPrivate;
    private String defaultBranch;
    private boolean canPush;      // 이 토큰으로 해당 저장소에 push 권한이 있는지
}
