package com.safelink.backend.controller;

import com.safelink.backend.dto.ApiResponse;
import com.safelink.backend.service.MemberService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

@CrossOrigin(origins = "*", allowedHeaders = "*")
@RestController
@RequestMapping("/api/find-id")
public class FindIdController {

    @Autowired
    private MemberService memberService;

    @PostMapping
    public ApiResponse findId(@RequestBody Map<String, String> body) {
        String membNm = body.get("membNm");
        String membEmail = body.get("membEmail");

        if (membNm == null || membNm.isBlank() || membEmail == null || membEmail.isBlank()) {
            return new ApiResponse(false, "이름과 이메일을 입력해주세요.");
        }

        return memberService.findId(membNm, membEmail);
    }
}
