package com.safelink.backend.service;

import com.safelink.backend.Repository.MemberRepository;
import com.safelink.backend.Repository.ScanResultRepository;
import com.safelink.backend.dto.ApiResponse;
import com.safelink.backend.entity.Member;
import com.safelink.backend.entity.SbomFile;
import com.safelink.backend.exception.FileAccessDeniedException;
import jakarta.mail.Session;
import jakarta.mail.internet.MimeMessage;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.ValueOperations;
import org.springframework.mail.MailSendException;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.mock.web.MockMultipartFile;

import java.time.Duration;
import java.util.List;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class ReportMailServiceTest {

    @Mock
    private SbomFileService sbomFileService;

    @Mock
    private MemberRepository memberRepository;

    @Mock
    private ScanResultRepository scanResultRepository;

    @Mock
    private JavaMailSender mailSender;

    @Mock
    private StringRedisTemplate redisTemplate;

    @Mock
    private ValueOperations<String, String> valueOperations;

    @InjectMocks
    private ReportMailService reportMailService;

    private final MockMultipartFile pdf =
            new MockMultipartFile("report", "report.pdf", "application/pdf", "%PDF-1.3 test".getBytes());

    @BeforeEach
    void setUp() {
        lenient().when(redisTemplate.opsForValue()).thenReturn(valueOperations);
    }

    private SbomFile ownedFile() {
        SbomFile file = new SbomFile();
        file.setFileSeq(7L);
        file.setMembSeq(1L);
        file.setFileNm("project.zip");
        when(sbomFileService.requireOwnedFile(7L, 1L)).thenReturn(file);
        return file;
    }

    private void memberWithEmail(String email) {
        Member member = new Member();
        member.setMembNm("홍길동");
        member.setMembEmail(email);
        when(memberRepository.findByMembSeq(1L)).thenReturn(Optional.of(member));
    }

    @Test
    @DisplayName("본인 파일이면 PDF를 첨부해 본인 이메일로 보내고 가린 주소를 돌려준다")
    void sendReportMail_성공() {
        ownedFile();
        memberWithEmail("jyouwe02@gmail.com");
        when(valueOperations.setIfAbsent(eq("reportmail:1"), anyString(), any(Duration.class))).thenReturn(true);
        when(scanResultRepository.findByFileSeq(7L)).thenReturn(List.of());
        when(mailSender.createMimeMessage()).thenReturn(new MimeMessage((Session) null));

        ApiResponse result = reportMailService.sendReportMail(7L, 1L, pdf);

        assertThat(result.isSuccess()).isTrue();
        assertThat(result.getMessage()).isEqualTo("jy***@gmail.com로 보고서를 보냈습니다.");
        verify(mailSender, times(1)).send(any(MimeMessage.class));
    }

    @Test
    @DisplayName("남의 파일이면 소유권 예외가 그대로 올라가고 메일을 보내지 않는다")
    void sendReportMail_남의_파일() {
        when(sbomFileService.requireOwnedFile(7L, 2L))
                .thenThrow(new FileAccessDeniedException("본인 소유의 파일만 조회할 수 있습니다."));

        assertThatThrownBy(() -> reportMailService.sendReportMail(7L, 2L, pdf))
                .isInstanceOf(FileAccessDeniedException.class);
        verify(mailSender, never()).send(any(MimeMessage.class));
    }

    @Test
    @DisplayName("PDF가 아닌 파일은 거절한다")
    void sendReportMail_PDF_아님() {
        ownedFile();
        MockMultipartFile notPdf = new MockMultipartFile("report", "report.pdf", "application/pdf", "hello".getBytes());

        ApiResponse result = reportMailService.sendReportMail(7L, 1L, notPdf);

        assertThat(result.isSuccess()).isFalse();
        assertThat(result.getMessage()).isEqualTo("PDF 보고서만 보낼 수 있습니다.");
        verify(mailSender, never()).send(any(MimeMessage.class));
    }

    @Test
    @DisplayName("1분 안에 다시 보내면 거절한다")
    void sendReportMail_쿨다운() {
        ownedFile();
        memberWithEmail("jyouwe02@gmail.com");
        when(valueOperations.setIfAbsent(eq("reportmail:1"), anyString(), any(Duration.class))).thenReturn(false);

        ApiResponse result = reportMailService.sendReportMail(7L, 1L, pdf);

        assertThat(result.isSuccess()).isFalse();
        verify(mailSender, never()).send(any(MimeMessage.class));
    }

    @Test
    @DisplayName("발송에 실패하면 쿨다운을 풀어 바로 다시 시도할 수 있게 한다")
    void sendReportMail_발송_실패() {
        ownedFile();
        memberWithEmail("jyouwe02@gmail.com");
        when(valueOperations.setIfAbsent(eq("reportmail:1"), anyString(), any(Duration.class))).thenReturn(true);
        when(scanResultRepository.findByFileSeq(7L)).thenReturn(List.of());
        when(mailSender.createMimeMessage()).thenReturn(new MimeMessage((Session) null));
        doThrow(new MailSendException("smtp down")).when(mailSender).send(any(MimeMessage.class));

        ApiResponse result = reportMailService.sendReportMail(7L, 1L, pdf);

        assertThat(result.isSuccess()).isFalse();
        verify(redisTemplate).delete("reportmail:1");
    }

    @Test
    @DisplayName("이메일 앞 두 글자만 남기고 가린다")
    void maskEmail() {
        assertThat(ReportMailService.maskEmail("jyouwe02@gmail.com")).isEqualTo("jy***@gmail.com");
        assertThat(ReportMailService.maskEmail("a@b.com")).isEqualTo("a***@b.com");
    }
}
