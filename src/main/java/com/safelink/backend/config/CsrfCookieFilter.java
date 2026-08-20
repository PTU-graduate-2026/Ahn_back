package com.safelink.backend.config;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

/**
 * Spring Security 6의 CSRF 토큰은 기본적으로 "지연 로딩(deferred)"이다.
 * 즉, 요청 처리 체인 어딘가에서 실제로 CsrfToken#getToken()을 호출해줘야만
 * 그 시점에 토큰이 생성되고 CookieCsrfTokenRepository가 쿠키를 응답에 심는다.
 *
 * 우리는 서버 렌더링 템플릿(Thymeleaf 등)이 없는 순수 REST API라서
 * 아무도 CsrfToken을 "읽지" 않고, 그러면 쿠키가 영원히 안 내려간다
 * (SPA에서 자주 걸리는 함정). 그래서 모든 요청마다 강제로 한 번 읽어서
 * 쿠키가 실제로 세팅되도록 만드는 필터.
 */
public class CsrfCookieFilter extends OncePerRequestFilter {

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain)
            throws ServletException, IOException {
        CsrfToken csrfToken = (CsrfToken) request.getAttribute(CsrfToken.class.getName());
        if (csrfToken != null) {
            // 이 호출 자체가 트리거. 반환값은 안 써도 된다.
            csrfToken.getToken();
        }
        filterChain.doFilter(request, response);
    }
}
