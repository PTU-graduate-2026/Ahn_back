package com.safelink.backend.controller;

import com.safelink.backend.dto.ApiResponse;
import com.safelink.backend.dto.SignupRequest;
import com.safelink.backend.service.MemberService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.web.bind.annotation.*;
import java.util.Map;

@RestController
@RequestMapping("/api")
public class LoginController {

    @Autowired
    private MemberService memberService;

    @PostMapping("/signup")
    public ApiResponse signup(@RequestBody SignupRequest request) {
        return memberService.signUp(request);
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

    // 로그아웃: 서버(Redis)의 세션을 삭제한다.
    // 세션 쿠키는 HttpOnly라 프론트 JS로는 지울 수 없으므로, 서버에서 세션을 없애야
    // 브라우저에 쿠키가 남아 있어도 더 이상 로그인 상태로 인정되지 않는다
    // (공용 PC에서 로그아웃 후 다음 사람이 이전 사용자 정보를 보는 것을 막음).
    // 이미 세션이 만료된 경우에도 성공으로 응답한다 - 결과적으로 "로그아웃된 상태"는 같기 때문.
    @PostMapping("/logout")
    public ApiResponse logout(HttpServletRequest request) {
        HttpSession session = request.getSession(false);
        if (session != null) {
            session.invalidate();
        }
        return new ApiResponse(true, "로그아웃되었습니다.");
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
        if (membSeq == null) {
            return;
        }
        // 세션 고정(Session Fixation) 방지: 인증은 Spring Security 흐름이 아니라 이 컨트롤러가
        // 직접 처리하므로 세션 ID가 자동으로 교체되지 않는다. 공격자가 미리 심어둔 세션 쿠키를
        // 피해자가 그대로 들고 로그인하면 그 세션이 인증되어 버린다.
        // 따라서 로그인 성공 시점에 기존 세션을 폐기하고 새 세션을 발급한다.
        HttpSession oldSession = request.getSession(false);
        if (oldSession != null) {
            oldSession.invalidate();
        }
        HttpSession newSession = request.getSession(true);
        newSession.setAttribute("membSeq", ((Number) membSeq).longValue());
    }
}