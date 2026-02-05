package com.safelink.backend.controller;
import com.safelink.backend.dto.ApiResponse;
import com.safelink.backend.entity.Member;
import com.safelink.backend.service.MemberService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.web.bind.annotation.*;

import java.util.Map; // 꼭 있어야 합니다!
@CrossOrigin(origins = "https://zerocheck-sbom.store")
@RestController
@RequestMapping("/api")
public class LoginController { // 파일명이 LoginController.java 라면 이 이름이 맞습니다!

    @Autowired
    private MemberService memberService;  //MemberService를 불러오는 코드

    // 1. 회원가입 기능 (기존에 쓰던 것)
    @PostMapping("/signup")
    public ApiResponse signup(@RequestBody Member member) {
        return memberService.signUp(member);
    }

    // 2. 로그인 및 잠금 로직 기능 (새로 추가!)
    @PostMapping("/login") // post 방식은 노출되면 안돼서 씀
    public ApiResponse login(@RequestBody Map<String, String> loginData) {
        String id = loginData.get("membId");
        String pwd = loginData.get("membPwd");

        return memberService.login(id, pwd);
    }
}