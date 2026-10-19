package com.safelink.backend.service;

import com.safelink.backend.Repository.MemberRepository;
import com.safelink.backend.dto.ApiResponse;
import com.safelink.backend.entity.Member;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.time.LocalDateTime;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class MemberServiceTest {

    @Mock
    private MemberRepository memberRepository;

    @Mock
    private PasswordEncoder passwordEncoder;

    @InjectMocks
    private MemberService memberService;

    @Test
    @DisplayName("탈퇴 본인확인: 비밀번호가 틀리면 실패하고 로그인 실패 횟수가 올라간다")
    void verifyIdentityForWithdraw_비밀번호_틀림() {
        Member member = new Member();
        member.setMembPwd("encoded");
        member.setSalt("salt1234");
        member.setLgnFa(0);
        member.setStatCd("1");
        when(passwordEncoder.matches("wrongsalt1234", "encoded")).thenReturn(false);

        ApiResponse result = memberService.verifyIdentityForWithdraw(member, "wrong", null);

        assertThat(result).isNotNull();
        assertThat(result.isSuccess()).isFalse();
        assertThat(member.getLgnFa()).isEqualTo(1);
    }

    @Test
    @DisplayName("탈퇴 본인확인: 비밀번호가 맞으면 통과(null)")
    void verifyIdentityForWithdraw_비밀번호_맞음() {
        Member member = new Member();
        member.setMembPwd("encoded");
        member.setSalt("salt1234");
        member.setLgnFa(2);
        member.setStatCd("1");
        when(passwordEncoder.matches("password123salt1234", "encoded")).thenReturn(true);

        assertThat(memberService.verifyIdentityForWithdraw(member, "password123", null)).isNull();
        assertThat(member.getLgnFa()).isZero();
    }

    @Test
    @DisplayName("탈퇴 본인확인: 잠긴 계정은 비밀번호가 맞아도 거부")
    void verifyIdentityForWithdraw_잠긴계정() {
        Member member = new Member();
        member.setStatCd("2");
        member.setLockDt(LocalDateTime.now());

        ApiResponse result = memberService.verifyIdentityForWithdraw(member, "password123", null);

        assertThat(result).isNotNull();
        assertThat(result.getMessage()).contains("잠겨");
    }

    @Test
    @DisplayName("탈퇴 본인확인: 비밀번호도 구글 토큰도 없으면 거부")
    void verifyIdentityForWithdraw_확인수단_없음() {
        ApiResponse result = memberService.verifyIdentityForWithdraw(new Member(), null, null);

        assertThat(result).isNotNull();
        assertThat(result.isSuccess()).isFalse();
    }

    @Test
    @DisplayName("이름과 이메일이 일치하면 아이디를 반환한다")
    void findId_성공() {
        // given
        Member member = new Member();
        member.setMembId("testUser123");
        member.setMembNm("안정연");
        member.setMembEmail("h625062@gmail.com");

        when(memberRepository.findFirstByMembNmAndMembEmail("안정연", "h625062@gmail.com"))
                .thenReturn(Optional.of(member));

        // when
        ApiResponse result = memberService.findId("안정연", "h625062@gmail.com");

        // then
        assertThat(result.isSuccess()).isTrue();
        assertThat(result.getMessage()).isEqualTo("아이디를 찾았습니다.");
        assertThat(result.getData()).isNotNull();
    }

    @Test
    @DisplayName("일치하는 회원이 없으면 실패 응답을 반환한다")
    void findId_실패_회원없음() {
        // given
        when(memberRepository.findFirstByMembNmAndMembEmail("없는사람", "none@test.com"))
                .thenReturn(Optional.empty());

        // when
        ApiResponse result = memberService.findId("없는사람", "none@test.com");

        // then
        assertThat(result.isSuccess()).isFalse();
        assertThat(result.getMessage()).isEqualTo("일치하는 회원 정보가 없습니다.");
    }
}
