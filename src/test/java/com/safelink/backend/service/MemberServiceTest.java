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

import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class MemberServiceTest {

    @Mock
    private MemberRepository memberRepository;

    @InjectMocks
    private MemberService memberService;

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
