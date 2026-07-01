package com.safelink.backend.controller;

import com.safelink.backend.dto.ApiResponse;
import com.safelink.backend.entity.Member;
import com.safelink.backend.service.MemberService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.web.bind.annotation.*;
import java.util.Map;

@CrossOrigin(origins = "*", allowedHeaders = "*")
@RestController
@RequestMapping("/api")
public class LoginController {

    @Autowired
    private MemberService memberService;

    @PostMapping("/signup")
    public ApiResponse signup(@RequestBody Member member) {
        return memberService.signUp(member);
    }

    @PostMapping("/login")
    public ApiResponse login(@RequestBody Map<String, String> loginData) {
        String id = loginData.get("membId");
        String pwd = loginData.get("membPwd");
        return memberService.login(id, pwd);
    }

    @PostMapping("/auth/google")
    public ApiResponse googleLogin(@RequestBody Map<String, String> body) {
        String idToken = body.get("idToken");
        return memberService.googleLogin(idToken);
    }
}