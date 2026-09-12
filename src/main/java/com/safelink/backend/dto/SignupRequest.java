package com.safelink.backend.dto;

import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

/**
 * 회원가입 요청 전용 DTO.
 *
 * 예전에는 컨트롤러가 JPA 엔티티(Member)를 그대로 @RequestBody로 받았는데,
 * 그러면 membSeq(PK)까지 클라이언트가 JSON으로 채워 보낼 수 있었다.
 * signUp()이 save()를 호출할 때 membSeq가 non-null이면 JPA가 insert가 아니라
 * merge(=UPDATE)를 수행하므로, 남의 회원 행을 통째로 덮어쓰는 계정 탈취가 가능했다.
 *
 * 가입에 실제로 필요한 4개 필드만 받도록 입력 표면을 제한한다.
 */
@Getter
@Setter
@NoArgsConstructor
public class SignupRequest {
    private String membId;
    private String membPwd;
    private String membNm;
    private String membEmail;
}
