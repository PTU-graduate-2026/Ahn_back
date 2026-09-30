package com.safelink.backend.config;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Configuration;
import org.springframework.web.servlet.config.annotation.InterceptorRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

@Configuration
public class WebConfig implements WebMvcConfigurer {

    @Autowired
    private AuthInterceptor authInterceptor;

    @Override
    public void addInterceptors(InterceptorRegistry registry) {
        registry.addInterceptor(authInterceptor)
                .addPathPatterns("/api/**")
                .excludePathPatterns(
                        "/api/login",
                        "/api/signup",
                        "/api/auth/google",
                        "/api/find-id",
                        "/api/password-reset/**",
                        "/api/csrf",
                        // 세션이 이미 만료된 상태에서 로그아웃해도 401이 아니라 정상 응답을 주기 위해 제외
                        "/api/logout"
                );
    }
}
