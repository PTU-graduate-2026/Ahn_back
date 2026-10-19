package com.safelink.backend.config;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.safelink.backend.Repository.MemberRepository;
import com.safelink.backend.dto.ApiResponse;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;
import org.springframework.web.servlet.HandlerInterceptor;

// /api/** 요청 중 로그인/회원가입 등 공개 경로를 제외한 나머지는
// 세션에 membSeq가 있어야만 통과시킨다. (WebConfig에서 등록)
@Component
public class AuthInterceptor implements HandlerInterceptor {

    private final ObjectMapper objectMapper = new ObjectMapper();

    @Autowired
    private MemberRepository memberRepository;

    @Override
    public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler) throws Exception {
        HttpSession session = request.getSession(false);
        Object membSeq = session != null ? session.getAttribute("membSeq") : null;

        if (membSeq == null) {
            return rejectUnauthorized(response);
        }

        // 탈퇴한 회원의 세션이 다른 기기/브라우저에 남아 있을 수 있다(세션은 Redis에 30분 유지).
        // 회원이 더 이상 없으면 그 세션을 끊고 로그인이 필요하다고 응답한다.
        if (!memberRepository.existsByMembSeq(((Number) membSeq).longValue())) {
            session.invalidate();
            return rejectUnauthorized(response);
        }
        return true;
    }

    private boolean rejectUnauthorized(HttpServletResponse response) throws Exception {
        response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
        response.setContentType("application/json;charset=UTF-8");
        response.getWriter().write(
                objectMapper.writeValueAsString(new ApiResponse(false, "로그인이 필요합니다."))
        );
        return false;
    }
}
