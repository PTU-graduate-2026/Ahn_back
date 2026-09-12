package com.safelink.backend.service;

import com.safelink.backend.dto.ApiResponse;
import com.safelink.backend.entity.Member;
import com.safelink.backend.Repository.MemberRepository;  // R 대문자
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Duration;
import java.util.Optional;
import java.util.UUID;

@Service
public class PasswordResetService {

    private static final Logger log = LoggerFactory.getLogger(PasswordResetService.class);

    private static final String TOKEN_KEY_PREFIX = "pwreset:";
    private static final Duration TOKEN_TTL = Duration.ofMinutes(30);
    private static final int MIN_PASSWORD_LENGTH = 8;
    private static final String RESET_LINK_BASE =
            "https://zerocheck-sbom.store/reset-password?token=";

    @Autowired
    private MemberRepository memberRepository;

    @Autowired
    private JavaMailSender mailSender;

    @Autowired
    private PasswordEncoder passwordEncoder;

    // 재설정 토큰을 프로세스 메모리(ConcurrentHashMap) 대신 Redis에 저장한다.
    //  - 서버 재시작 / 다중 인스턴스에서도 유지됨
    //  - TTL로 자동 만료되어 수동 정리가 필요 없음
    @Autowired
    private StringRedisTemplate redisTemplate;

    public ApiResponse requestPasswordReset(String email) {
        if (email == null || email.isBlank()) {
            return new ApiResponse(false, "이메일을 입력해주세요.");
        }

        // 가입 여부와 무관하게 항상 동일한 응답을 준다(계정 존재 여부 노출 방지).
        memberRepository.findFirstByMembEmail(email).ifPresent(member -> {
            String token = UUID.randomUUID().toString();
            redisTemplate.opsForValue().set(TOKEN_KEY_PREFIX + token, email, TOKEN_TTL);

            String resetLink = RESET_LINK_BASE + token;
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
                // 실패해도 응답 문구는 바꾸지 않는다(존재 여부 노출 방지). 원인은 서버 로그로만.
                log.error("비밀번호 재설정 메일 발송 실패", e);
            }
        });

        return new ApiResponse(true, "입력하신 이메일로 비밀번호 재설정 링크를 보냈습니다.");
    }

    @Transactional
    public ApiResponse confirmPasswordReset(String token, String newPassword) {
        if (token == null || token.isBlank() || newPassword == null || newPassword.isBlank()) {
            return new ApiResponse(false, "유효하지 않은 요청입니다.");
        }
        if (newPassword.length() < MIN_PASSWORD_LENGTH) {
            return new ApiResponse(false, "비밀번호는 " + MIN_PASSWORD_LENGTH + "자 이상이어야 합니다.");
        }

        // getAndDelete: 조회와 삭제를 원자적으로 → 토큰 1회용 보장
        String email = redisTemplate.opsForValue().getAndDelete(TOKEN_KEY_PREFIX + token);
        if (email == null) {
            return new ApiResponse(false, "링크가 만료되었거나 유효하지 않습니다.");
        }

        Optional<Member> memberOpt = memberRepository.findFirstByMembEmail(email);
        if (memberOpt.isEmpty()) {
            return new ApiResponse(false, "회원 정보를 찾을 수 없습니다.");
        }

        Member member = memberOpt.get();
        String salt = UUID.randomUUID().toString().substring(0, 8);
        member.setSalt(salt);
        member.setMembPwd(passwordEncoder.encode(newPassword + salt));
        return new ApiResponse(true, "비밀번호가 변경되었습니다.");
    }
}
