package com.safelink.backend.config;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.safelink.backend.dto.ApiResponse;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import org.springframework.stereotype.Component;
import org.springframework.web.servlet.HandlerInterceptor;

// /api/** 요청 중 로그인/회원가입 등 공개 경로를 제외한 나머지는
// 세션에 membSeq가 있어야만 통과시킨다. (WebConfig에서 등록)
@Component
public class AuthInterceptor implements HandlerInterceptor {

    private final ObjectMapper objectMapper = new ObjectMapper();

    @Override
    public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler) throws Exception {
        HttpSession session = request.getSession(false);
        Object membSeq = session != null ? session.getAttribute("membSeq") : null;

        if (membSeq == null) {
            response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
            response.setContentType("application/json;charset=UTF-8");
            response.getWriter().write(
                    objectMapper.writeValueAsString(new ApiResponse(false, "로그인이 필요합니다."))
            );
            return false;
        }
        return true;
    }
}
