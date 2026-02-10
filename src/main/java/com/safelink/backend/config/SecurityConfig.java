package com.safelink.backend.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;

@Configuration
public class SecurityConfig {

    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }

    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
        http
                .csrf(csrf -> csrf.disable()) // API 테스트를 위해 CSRF 비활성화
                .authorizeHttpRequests(auth -> auth
                        // 1. Swagger 관련 모든 경로 허용
                        .requestMatchers("/swagger-ui/**", "/v3/api-docs/**", "/swagger-resources/**", "/webjars/**").permitAll()
                        // 2. 로그인, 회원가입 API 허용 (프론트 연동 대비)
                        .requestMatchers("/api/login", "/api/signup").permitAll()
                        // 3. 그 외의 모든 요청은 일단 permitAll()로 두어 개발 편의성 확보
                        // (나중에 보안이 중요해지면 .authenticated()로 바꾸면 됩니다!)
                        .anyRequest().permitAll()
                );

        return http.build();
    }
}