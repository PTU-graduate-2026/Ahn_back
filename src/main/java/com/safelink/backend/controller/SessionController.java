package com.safelink.backend.controller;

import com.safelink.backend.dto.ApiResponse;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * 프론트가 "지금 저장된 로그인 상태가 진짜 서버 세션과 일치하는지" 확인하는 용도.
 * /api/** 라서 AuthInterceptor가 먼저 세션을 검사한다 - 세션이 없으면 여기 도달하기 전에
 * 이미 401이 응답되므로, 이 컨트롤러 자체는 "여기까지 왔다 = 로그인 상태가 유효하다"만 확인하면 됨.
 */
@RestController
@RequestMapping("/api/session")
public class SessionController {

    @GetMapping
    public ApiResponse check() {
        return new ApiResponse(true, "세션이 유효합니다.");
    }
}
