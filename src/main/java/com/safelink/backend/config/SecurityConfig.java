package com.safelink.backend.config;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.CorsConfigurationSource;
import org.springframework.web.cors.UrlBasedCorsConfigurationSource;

import static org.springframework.security.config.Customizer.withDefaults;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.authentication.www.BasicAuthenticationFilter;
import org.springframework.security.web.csrf.CookieCsrfTokenRepository;
import org.springframework.security.web.csrf.CsrfTokenRequestAttributeHandler;
// 이곳은 백엔드아 프론트가 출입할때 보안적인 요소들을 정리하는곳 경로 허용같은거 보안,cors,암호화 방 전체 설정
@Configuration
public class SecurityConfig {

    // HTTPS 환경에서는 COOKIE_SECURE=true 로 설정 (application.properties의 세션 쿠키와 동일 스위치).
    @Value("${COOKIE_SECURE:false}")
    private boolean cookieSecure;

    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }

    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
        CookieCsrfTokenRepository csrfTokenRepository = CookieCsrfTokenRepository.withHttpOnlyFalse();
        // HttpOnly=false여야 프론트 JS(axios)가 쿠키 값을 읽어서 헤더에 실어 보낼 수 있다.
        // XSRF-TOKEN 쿠키에도 SameSite=Lax, (HTTPS면) Secure 속성을 붙인다.
        csrfTokenRepository.setCookieCustomizer(cookie -> cookie
                .sameSite("Lax")
                .secure(cookieSecure));

        CsrfTokenRequestAttributeHandler csrfRequestHandler = new CsrfTokenRequestAttributeHandler();
        // 기본 핸들러(XorCsrfTokenRequestAttributeHandler)는 토큰을 매번 다르게 인코딩해서
        // SPA가 쿠키 값을 그대로 헤더에 넣는 단순한 방식과 안 맞는다. SPA용으로는 이 핸들러가 표준.

        http
                .cors(withDefaults()) // ★ 이게 있어야 '나 CORS 허용할 거야!'라고 선언하는 겁니다.
                .csrf(csrf -> csrf
                        .csrfTokenRepository(csrfTokenRepository)
                        // CI는 쿠키 세션이 아니라 Bearer 토큰으로 인증하므로 CSRF 대상이 아니다.
                        .ignoringRequestMatchers("/api/ci/**")
                        .csrfTokenRequestHandler(csrfRequestHandler)
                )
                .addFilterAfter(new CsrfCookieFilter(), BasicAuthenticationFilter.class)
                // 위 필터가 매 요청마다 CsrfToken을 "읽어서" 지연 로딩을 트리거 -> 쿠키가 실제로 내려감
                .authorizeHttpRequests(auth -> auth
                        // 1. Swagger 관련 모든 경로 허용
                        .requestMatchers("/swagger-ui/**", "/v3/api-docs/**", "/swagger-resources/**", "/webjars/**").permitAll()
                        // 2. 로그인, 회원가입 API 허용 (프론트 연동 대비)
                        .requestMatchers("/api/login", "/api/signup").permitAll()
                        // 3. 나머지 요청은 Spring Security 레벨에서는 permitAll이지만,
                        // 실제 로그인 여부 검사는 AuthInterceptor(config/AuthInterceptor.java)가
                        // 세션의 membSeq를 확인해서 처리한다. (Spring Security의 인증 매니저 대신
                        // 세션 기반의 가벼운 인터셉터로 처리 - 이 프로젝트 규모에 맞춤)
                        .anyRequest().permitAll()
                );

        return http.build();
    }
    @Bean
    public CorsConfigurationSource corsConfigurationSource() {
        CorsConfiguration configuration = new CorsConfiguration();
        // "*"는 allowCredentials(true)와 함께 쓸 수 없고(브라우저가 차단함),
        // 세션 쿠키를 쓰려면 정확한 origin을 지정해야 한다.
        //
        // 운영 환경(nginx가 /api/를 백엔드로 프록시하는 구조, 트러블슈팅_2026-07-01.md 참고)에서는
        // 브라우저가 항상 프론트 origin 하나로만 요청하기 때문에 same-origin이라 이 CORS 설정 자체가
        // 적용되지 않는다 (같은 origin이면 브라우저가 CORS 프리플라이트를 하지 않음). 아래 origin은
        // 프론트 dev 서버(Vite, nginx 안 거치고 백엔드에 직접 요청)를 위한 것.
        // 프론트/백엔드가 별도 도메인으로 직접 통신하는 경우가 생기면 그 origin을 여기 추가할 것.
        configuration.setAllowedOrigins(java.util.Arrays.asList(
                "http://localhost:5173",   // 프론트 로컬 개발 서버 (Vite 기본 포트, nginx 안 거치고 직접 호출)
                "https://zerocheck-sbom.store" // 운영 배포 origin. 같은 origin이라도 최신 브라우저는 POST 등에 Origin 헤더를 붙이는 경우가 있어서,
                                                 // Spring의 CorsFilter가 이를 감지해 목록에 없으면 "Invalid CORS request"(403)로 막는다. 직접 겪고 추가함.
        ));
        configuration.setAllowedMethods(java.util.Arrays.asList("GET", "POST", "PUT", "DELETE", "OPTIONS"));
        configuration.setAllowedHeaders(java.util.Arrays.asList("*"));
        configuration.setAllowCredentials(true); // 세션 쿠키(JSESSIONID)를 프론트로 주고받기 위해 필요

        UrlBasedCorsConfigurationSource source = new UrlBasedCorsConfigurationSource();
        source.registerCorsConfiguration("/**", configuration);
        return source;
    }
}

