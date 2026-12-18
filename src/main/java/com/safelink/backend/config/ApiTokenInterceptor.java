package com.safelink.backend.config;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.safelink.backend.dto.ApiResponse;
import com.safelink.backend.service.ApiTokenService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;
import org.springframework.web.servlet.HandlerInterceptor;

import java.util.Optional;

// /api/ci/** 는 로그인 세션 대신 "Authorization: Bearer zcs_..." 토큰으로 인증한다.
// 통과하면 request 속성 "ciMembSeq"에 토큰 주인의 회원 번호를 넣어둔다.
@Component
public class ApiTokenInterceptor implements HandlerInterceptor {

    public static final String MEMB_SEQ_ATTRIBUTE = "ciMembSeq";
    private static final String BEARER = "Bearer ";

    private final ObjectMapper objectMapper = new ObjectMapper();

    @Autowired
    private ApiTokenService apiTokenService;

    @Override
    public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler) throws Exception {
        String header = request.getHeader("Authorization");
        if (header != null && header.startsWith(BEARER)) {
            Optional<Long> membSeq = apiTokenService.authenticate(header.substring(BEARER.length()).trim());
            if (membSeq.isPresent()) {
                request.setAttribute(MEMB_SEQ_ATTRIBUTE, membSeq.get());
                return true;
            }
        }
        response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
        response.setContentType("application/json;charset=UTF-8");
        response.getWriter().write(objectMapper.writeValueAsString(
                new ApiResponse(false, "유효한 API 토큰이 필요합니다. (Authorization: Bearer <토큰>)")));
        return false;
    }
}
