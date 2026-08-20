package com.safelink.backend.controller;

import com.safelink.backend.dto.ApiResponse;
import com.safelink.backend.entity.Member;
import com.safelink.backend.service.MemberService;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.web.bind.annotation.*;
import java.util.Map;

@RestController
@RequestMapping("/api")
public class LoginController {

    @Autowired
    private MemberService memberService;

    @PostMapping("/signup")
    public ApiResponse signup(@RequestBody Member member) {
        return memberService.signUp(member);
    }

    @PostMapping("/login")
    public ApiResponse login(@RequestBody Map<String, String> loginData, HttpServletRequest request) {
        String id = loginData.get("membId");
        String pwd = loginData.get("membPwd");
        ApiResponse result = memberService.login(id, pwd);
        bindSessionIfSuccess(result, request);
        return result;
    }

    @PostMapping("/auth/google")
    public ApiResponse googleLogin(@RequestBody Map<String, String> body, HttpServletRequest request) {
        String idToken = body.get("idToken");
        ApiResponse result = memberService.googleLogin(idToken);
        bindSessionIfSuccess(result, request);
        return result;
    }

    // 로그인/구글로그인이 성공하면 응답에 담긴 membSeq를 세션에 저장한다.
    // 이후 요청들은 클라이언트가 보내는 membSeq를 믿지 않고 이 세션값만 신뢰한다.
    @SuppressWarnings("unchecked")
    private void bindSessionIfSuccess(ApiResponse result, HttpServletRequest request) {
        if (result == null || !result.isSuccess() || !(result.getData() instanceof Map)) {
            return;
        }
        Map<String, Object> data = (Map<String, Object>) result.getData();
        Object membSeq = data.get("membSeq");
        if (membSeq != null) {
            request.getSession(true).setAttribute("membSeq", ((Number) membSeq).longValue());
        }
    }
}