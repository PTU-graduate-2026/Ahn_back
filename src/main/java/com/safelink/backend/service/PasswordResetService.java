package com.safelink.backend.service;

import com.safelink.backend.dto.ApiResponse;
import com.safelink.backend.entity.Member;
import com.safelink.backend.Repository.MemberRepository;  // R 대문자
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

@Service
public class PasswordResetService {

    @Autowired
    private MemberRepository memberRepository;

    @Autowired
    private JavaMailSender mailSender;

    @Autowired
    private PasswordEncoder passwordEncoder;

    private final ConcurrentHashMap<String, TokenEntry> tokenStore = new ConcurrentHashMap<>();

    private static class TokenEntry {
        String email;
        LocalDateTime expiry;
        TokenEntry(String email) {
            this.email = email;
            this.expiry = LocalDateTime.now().plusMinutes(30);
        }
        boolean isExpired() {
            return LocalDateTime.now().isAfter(expiry);
        }
    }

    public ApiResponse requestPasswordReset(String email) {
        if (email == null || email.isBlank()) {
            return new ApiResponse(false, "이메일을 입력해주세요.");
        }
        Optional<Member> memberOpt = memberRepository.findFirstByMembEmail(email);
        if (memberOpt.isPresent()) {
            String token = UUID.randomUUID().toString();
            tokenStore.put(token, new TokenEntry(email));
            String resetLink = "https://zerocheck-sbom.store/reset-password?token=" + token;
            try {
                SimpleMailMessage message = new SimpleMailMessage();
                message.setTo(email);
                message.setSubject("[ZeroCheck SBOM] 비밀번호 재설정 링크");
                message.setText(
                        "비밀번호 재설정을 요청하셨습니다.\n\n" +
                                "아래 링크를 클릭해 새 비밀번호를 설정해주세요 (30분 유효):\n" +
                                resetLink + "\n\n" +
                                "본인이 요청하지 않으셨다면 이 메일을 무시하세요."
                );
                mailSender.send(message);
            } catch (Exception e) {
                return new ApiResponse(false, "메일 발송 실패: " + e.getMessage());
            }
        }
        return new ApiResponse(true, "입력하신 이메일로 비밀번호 재설정 링크를 보냈습니다.");
    }

    @Transactional
    public ApiResponse confirmPasswordReset(String token, String newPassword) {
        if (token == null || newPassword == null || newPassword.isBlank()) {
            return new ApiResponse(false, "유효하지 않은 요청입니다.");
        }
        TokenEntry entry = tokenStore.get(token);
        if (entry == null || entry.isExpired()) {
            tokenStore.remove(token);
            return new ApiResponse(false, "링크가 만료되었거나 유효하지 않습니다.");
        }
        Optional<Member> memberOpt = memberRepository.findFirstByMembEmail(entry.email);
        if (memberOpt.isEmpty()) {
            return new ApiResponse(false, "회원 정보를 찾을 수 없습니다.");
        }
        Member member = memberOpt.get();
        String salt = UUID.randomUUID().toString().substring(0, 8);
        member.setSalt(salt);
        member.setMembPwd(passwordEncoder.encode(newPassword + salt));
        tokenStore.remove(token);
        return new ApiResponse(true, "비밀번호가 변경되었습니다.");
    }
}