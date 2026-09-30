package com.safelink.backend.controller;

import com.safelink.backend.dto.ApiResponse;
import com.safelink.backend.dto.WithdrawRequest;
import com.safelink.backend.service.MemberWithdrawService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpSession;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/members")
@Tag(name = "회원", description = "회원 탈퇴 등 로그인한 회원 본인 계정 관리 API")
public class MemberController {

    @Autowired
    private MemberWithdrawService memberWithdrawService;

    // 세션에 로그인 시 저장해둔 membSeq를 꺼낸다. (/api/** 는 AuthInterceptor가 이미 로그인 여부를 검증)
    private Long requireMembSeq(HttpSession session) {
        Object membSeq = session.getAttribute("membSeq");
        if (membSeq == null) {
            throw new IllegalStateException("세션에 회원 정보가 없습니다.");
        }
        return ((Number) membSeq).longValue();
    }

    // 비밀번호가 틀려도 401이 아니라 success:false(200)로 응답한다.
    // 프론트는 401을 받으면 로그아웃 처리하므로, 오타 한 번에 로그아웃되지 않게 하기 위함.
    @Operation(
            summary = "회원 탈퇴",
            description = "비밀번호(또는 구글 계정 idToken)로 본인확인 후 회원 정보와 업로드한 파일·분석 결과를 모두 삭제합니다. 되돌릴 수 없습니다."
    )
    @PostMapping("/me/withdraw")
    public ApiResponse withdraw(@RequestBody WithdrawRequest request, HttpSession session) {
        ApiResponse result = memberWithdrawService.withdraw(
                requireMembSeq(session), request.getMembPwd(), request.getIdToken());
        if (result.isSuccess()) {
            // 탈퇴가 끝났으면 이 브라우저의 로그인 세션도 바로 끊는다.
            session.invalidate();
        }
        return result;
    }
}
