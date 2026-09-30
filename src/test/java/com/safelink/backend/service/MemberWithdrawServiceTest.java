package com.safelink.backend.service;

import com.safelink.backend.Repository.MemberRepository;
import com.safelink.backend.Repository.SbomComponentRepository;
import com.safelink.backend.Repository.SbomFileRepository;
import com.safelink.backend.Repository.ScanResultRepository;
import com.safelink.backend.dto.ApiResponse;
import com.safelink.backend.entity.Member;
import com.safelink.backend.entity.SbomFile;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class MemberWithdrawServiceTest {

    @Mock
    private MemberRepository memberRepository;

    @Mock
    private MemberService memberService;

    @Mock
    private SbomFileRepository sbomFileRepository;

    @Mock
    private ScanResultRepository scanResultRepository;

    @Mock
    private SbomComponentRepository sbomComponentRepository;

    @InjectMocks
    private MemberWithdrawService memberWithdrawService;

    private Member member() {
        Member member = new Member();
        member.setMembSeq(1L);
        member.setMembId("user01");
        member.setMembEmail("user01@example.com");
        return member;
    }

    @Test
    @DisplayName("본인확인에 실패하면 아무것도 삭제하지 않는다")
    void withdraw_본인확인_실패() {
        Member member = member();
        when(memberRepository.findByMembSeq(1L)).thenReturn(Optional.of(member));
        when(memberService.verifyIdentityForWithdraw(member, "wrong", null))
                .thenReturn(new ApiResponse(false, "비밀번호가 틀렸습니다. (실패 횟수: 1)"));

        ApiResponse result = memberWithdrawService.withdraw(1L, "wrong", null);

        assertThat(result.isSuccess()).isFalse();
        verify(memberRepository, never()).delete(any());
        verifyNoInteractions(scanResultRepository, sbomComponentRepository);
    }

    @Test
    @DisplayName("본인확인에 성공하면 분석 결과, 구성요소, 파일, 업로드 원본, 회원 정보를 모두 삭제한다")
    void withdraw_성공_전체삭제(@TempDir Path dir) throws Exception {
        Member member = member();
        Path uploaded = Files.writeString(dir.resolve("upload.zip"), "data");
        SbomFile file = new SbomFile();
        file.setFileSeq(10L);
        file.setMembSeq(1L);
        file.setFilePath(uploaded.toString());

        when(memberRepository.findByMembSeq(1L)).thenReturn(Optional.of(member));
        when(memberService.verifyIdentityForWithdraw(member, "password123", null)).thenReturn(null);
        when(sbomFileRepository.findByMembSeqOrderByUploadDtDesc(1L)).thenReturn(List.of(file));

        ApiResponse result = memberWithdrawService.withdraw(1L, "password123", null);

        assertThat(result.isSuccess()).isTrue();
        verify(scanResultRepository).deleteByFileSeqIn(List.of(10L));
        verify(sbomComponentRepository).deleteByFileSeqIn(List.of(10L));
        verify(sbomFileRepository).deleteAllInBatch(List.of(file));
        verify(memberRepository).delete(member);
        assertThat(uploaded).doesNotExist();
    }

    @Test
    @DisplayName("업로드한 파일이 없어도 회원 정보는 삭제된다")
    void withdraw_파일없음() {
        Member member = member();
        when(memberRepository.findByMembSeq(1L)).thenReturn(Optional.of(member));
        when(memberService.verifyIdentityForWithdraw(member, "password123", null)).thenReturn(null);
        when(sbomFileRepository.findByMembSeqOrderByUploadDtDesc(1L)).thenReturn(List.of());

        ApiResponse result = memberWithdrawService.withdraw(1L, "password123", null);

        assertThat(result.isSuccess()).isTrue();
        verify(memberRepository).delete(member);
        verifyNoInteractions(scanResultRepository, sbomComponentRepository);
    }

    @Test
    @DisplayName("이미 없는 회원이면 실패한다")
    void withdraw_회원없음() {
        when(memberRepository.findByMembSeq(99L)).thenReturn(Optional.empty());

        ApiResponse result = memberWithdrawService.withdraw(99L, "password123", null);

        assertThat(result.isSuccess()).isFalse();
        verifyNoInteractions(memberService);
    }
}
