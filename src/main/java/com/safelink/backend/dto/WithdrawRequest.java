package com.safelink.backend.dto;

import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

/**
 * 회원 탈퇴 요청. 본인확인 수단으로 둘 중 하나를 보낸다.
 *  - membPwd: 아이디/비밀번호로 가입한 계정
 *  - idToken: 구글로 가입한 계정 (비밀번호를 모르므로 구글 로그인으로 다시 확인)
 */
@Getter
@Setter
@NoArgsConstructor
public class WithdrawRequest {
    private String membPwd;
    private String idToken;
}
