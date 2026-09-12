package com.safelink.backend.service;

import com.safelink.backend.Repository.MemberRepository;
import com.safelink.backend.dto.ApiResponse;
import com.safelink.backend.entity.Member;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.ValueOperations;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class PasswordResetServiceTest {

    @Mock
    private MemberRepository memberRepository;

    @Mock
    private JavaMailSender mailSender;

    @Mock
    private PasswordEncoder passwordEncoder;

    @Mock
    private StringRedisTemplate redisTemplate;

    @Mock
    private ValueOperations<String, String> valueOperations;

    @InjectMocks
    private PasswordResetService passwordResetService;

    @BeforeEach
    void setUp() {
        lenient().when(redisTemplate.opsForValue()).thenReturn(valueOperations);
    }

    @Test
    @DisplayName("이메일이 없으면 입력 요청 응답을 반환한다")
    void requestPasswordReset_이메일_없음() {
        ApiResponse result = passwordResetService.requestPasswordReset("");

        assertThat(result.isSuccess()).isFalse();
        assertThat(result.getMessage()).isEqualTo("이메일을 입력해주세요.");
    }

    @Test
    @DisplayName("가입된 이메일이면 메일을 발송하고 성공 응답을 반환한다")
    void requestPasswordReset_성공() {
        Member member = new Member();
        member.setMembEmail("h625062@gmail.com");

        when(memberRepository.findFirstByMembEmail("h625062@gmail.com"))
                .thenReturn(Optional.of(member));
        doNothing().when(mailSender).send(any(SimpleMailMessage.class));

        ApiResponse result = passwordResetService.requestPasswordReset("h625062@gmail.com");

        assertThat(result.isSuccess()).isTrue();
        verify(mailSender, times(1)).send(any(SimpleMailMessage.class));
    }

    @Test
    @DisplayName("유효하지 않은 토큰으로 비밀번호 변경 시 실패 응답을 반환한다")
    void confirmPasswordReset_유효하지_않은_토큰() {
        ApiResponse result = passwordResetService.confirmPasswordReset("invalid-token", "newPassword123");

        assertThat(result.isSuccess()).isFalse();
        assertThat(result.getMessage()).isEqualTo("링크가 만료되었거나 유효하지 않습니다.");
    }

    @Test
    @DisplayName("토큰과 새 비밀번호가 null이면 실패 응답을 반환한다")
    void confirmPasswordReset_입력값_없음() {
        ApiResponse result = passwordResetService.confirmPasswordReset(null, null);

        assertThat(result.isSuccess()).isFalse();
        assertThat(result.getMessage()).isEqualTo("유효하지 않은 요청입니다.");
    }
}
