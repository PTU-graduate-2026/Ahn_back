package com.safelink.backend.controller;

import com.safelink.backend.dto.ApiResponse;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * 프론트가 로그인 등 첫 POST를 보내기 전에 한 번 호출하는 "워밍업" 엔드포인트.
 * CsrfToken 파라미터를 받는 것만으로 토큰이 생성되고, CsrfCookieFilter가
 * 응답에 XSRF-TOKEN 쿠키를 심어준다. 로그인 자체는 CSRF 검사에서 제외되어
 * 있지 않으므로(=검사 대상), 이 호출이 없으면 첫 로그인 POST가 항상 403이 난다.
 */
@RestController
@RequestMapping("/api/csrf")
public class CsrfController {

    @GetMapping
    public ApiResponse warmUp(CsrfToken csrfToken) {
        return new ApiResponse(true, "csrf token issued");
    }
}
