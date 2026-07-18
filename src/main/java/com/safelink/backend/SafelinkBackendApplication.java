package com.safelink.backend;

import jakarta.annotation.PostConstruct;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.scheduling.annotation.EnableScheduling;

import java.util.TimeZone; // 2. 추가: 시간대 설정 도구

@SpringBootApplication
@EnableScheduling
public class SafelinkBackendApplication {

    // 🔥 3. 추가된 부분: 이 메서드가 우리 서버의 시계를 한국으로 고정합니다.
    @PostConstruct
    public void started() {
        TimeZone.setDefault(TimeZone.getTimeZone("Asia/Seoul"));
        System.out.println("현재 서버 시간: " + new java.util.Date()); // 서버 켤 때 시간 확인용
    }

    public static void main(String[] args) {
        SpringApplication.run(SafelinkBackendApplication.class, args);
    }
}