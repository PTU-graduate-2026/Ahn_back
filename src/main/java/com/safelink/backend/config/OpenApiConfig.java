package com.safelink.backend.config;

import io.swagger.v3.oas.models.OpenAPI;
import io.swagger.v3.oas.models.info.Info;
import io.swagger.v3.oas.models.info.License;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration
public class OpenApiConfig {

    @Bean
    public OpenAPI safelinkOpenAPI() {
        return new OpenAPI()
                .info(new Info()
                        .title("Zero Check SBOM API")
                        .description("SBOM/ZIP 업로드, 백그라운드 분석, 구성요소/취약점 조회, 자동 수정 ZIP 다운로드 API 문서")
                        .version("v1.0.0")
                        .license(new License().name("PTU Graduate Project")));
    }
}
