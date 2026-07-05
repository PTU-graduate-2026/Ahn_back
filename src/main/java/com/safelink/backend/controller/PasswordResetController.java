package com.safelink.backend.controller;

import com.safelink.backend.dto.ApiResponse;
import com.safelink.backend.service.PasswordResetService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

@CrossOrigin(origins = "*", allowedHeaders = "*")
@RestController
@RequestMapping("/api")
public class PasswordResetController {

    @Autowired
    private PasswordResetService passwordResetService;

    @PostMapping("/password-reset/request")
    public ApiResponse requestReset(@RequestBody Map<String, String> body) {
        String email = body.get("email");
        return passwordResetService.requestPasswordReset(email);
    }

    @PostMapping("/password-reset/confirm")
    public ApiResponse confirmReset(@RequestBody Map<String, String> body) {
        String token = body.get("token");
        String newPassword = body.get("newPassword");
        return passwordResetService.confirmPasswordReset(token, newPassword);
    }
}