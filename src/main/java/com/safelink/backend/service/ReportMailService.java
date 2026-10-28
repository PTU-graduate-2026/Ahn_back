package com.safelink.backend.service;

import com.safelink.backend.Repository.MemberRepository;
import com.safelink.backend.Repository.ScanResultRepository;
import com.safelink.backend.dto.ApiResponse;
import com.safelink.backend.entity.Member;
import com.safelink.backend.entity.SbomFile;
import com.safelink.backend.entity.ScanResult;
import jakarta.mail.internet.MimeMessage;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.core.io.ByteArrayResource;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.mail.javamail.MimeMessageHelper;
import org.springframework.stereotype.Service;
import org.springframework.web.multipart.MultipartFile;

import java.time.Duration;
import java.util.List;
import java.util.Map;

// 분석 결과 화면의 "메일로 보내기" — 프론트가 만든 PDF 보고서를 첨부해 로그인한 본인 이메일로 보낸다.
// 받는 주소를 요청에서 받지 않는 이유: 아무 주소로나 보낼 수 있으면 스팸 발송 창구가 되기 때문.
@Service
public class ReportMailService {

    private static final Logger log = LoggerFactory.getLogger(ReportMailService.class);

    private static final long MAX_PDF_BYTES = 15L * 1024 * 1024; // Gmail 첨부 한도(25MB) 안쪽
    private static final String COOLDOWN_KEY_PREFIX = "reportmail:";
    private static final Duration COOLDOWN = Duration.ofSeconds(60);
    private static final String RESULT_LINK_BASE = "https://zerocheck-sbom.store/scan-result/";

    @Autowired
    private SbomFileService sbomFileService;

    @Autowired
    private MemberRepository memberRepository;

    @Autowired
    private ScanResultRepository scanResultRepository;

    @Autowired
    private JavaMailSender mailSender;

    @Autowired
    private StringRedisTemplate redisTemplate;

    public ApiResponse sendReportMail(Long fileSeq, Long membSeq, MultipartFile report) {
        SbomFile file = sbomFileService.requireOwnedFile(fileSeq, membSeq);

        if (report == null || report.isEmpty()) {
            return new ApiResponse(false, "보고서 파일이 없습니다.");
        }
        if (report.getSize() > MAX_PDF_BYTES) {
            return new ApiResponse(false, "보고서 파일이 너무 큽니다.");
        }

        byte[] pdf;
        try {
            pdf = report.getBytes();
        } catch (Exception e) {
            return new ApiResponse(false, "보고서 파일을 읽지 못했습니다.");
        }
        // 확장자/Content-Type은 클라이언트가 마음대로 정할 수 있으니 실제 PDF 시그니처로 확인
        if (pdf.length < 5 || !new String(pdf, 0, 5).equals("%PDF-")) {
            return new ApiResponse(false, "PDF 보고서만 보낼 수 있습니다.");
        }

        Member member = memberRepository.findByMembSeq(membSeq).orElse(null);
        if (member == null || member.getMembEmail() == null || member.getMembEmail().isBlank()) {
            return new ApiResponse(false, "회원 정보에 이메일이 없습니다.");
        }

        // 연속 클릭·반복 호출로 메일이 쏟아지지 않게 회원당 60초에 한 번만
        Boolean first = redisTemplate.opsForValue()
                .setIfAbsent(COOLDOWN_KEY_PREFIX + membSeq, String.valueOf(fileSeq), COOLDOWN);
        if (!Boolean.TRUE.equals(first)) {
            return new ApiResponse(false, "잠시 후 다시 시도해주세요. 메일은 1분에 한 번 보낼 수 있습니다.");
        }

        try {
            MimeMessage message = mailSender.createMimeMessage();
            MimeMessageHelper helper = new MimeMessageHelper(message, true, "UTF-8");
            helper.setTo(member.getMembEmail());
            helper.setSubject("[ZeroCheck SBOM] 분석 결과 보고서 - " + file.getFileNm());
            helper.setText(buildBody(member, file, ScanResultDedup.dedupe(scanResultRepository.findByFileSeq(fileSeq))), false);
            helper.addAttachment("zerocheck-report-" + fileSeq + ".pdf", new ByteArrayResource(pdf), "application/pdf");
            mailSender.send(message);
        } catch (Exception e) {
            // 실패했으면 바로 다시 시도할 수 있게 쿨다운을 풀어 준다
            redisTemplate.delete(COOLDOWN_KEY_PREFIX + membSeq);
            log.error("분석 결과 메일 발송 실패: fileSeq={}", fileSeq, e);
            return new ApiResponse(false, "메일을 보내지 못했습니다. 잠시 후 다시 시도해주세요.");
        }

        String masked = maskEmail(member.getMembEmail());
        return new ApiResponse(true, masked + "로 보고서를 보냈습니다.", Map.of("to", masked));
    }

    private String buildBody(Member member, SbomFile file, List<ScanResult> results) {
        long critical = countSeverity(results, "Critical");
        long high = countSeverity(results, "High");
        long medium = countSeverity(results, "Medium");
        long low = countSeverity(results, "Low");

        StringBuilder body = new StringBuilder();
        body.append("안녕하세요 ").append(member.getMembNm()).append("님,\n\n");
        body.append("요청하신 '").append(file.getFileNm()).append("' 분석 결과 보고서를 첨부해 보내드립니다.\n\n");
        body.append("발견된 취약점: ").append(results.size()).append("개\n");
        body.append("  - CRITICAL: ").append(critical).append("개\n");
        body.append("  - HIGH:     ").append(high).append("개\n");
        body.append("  - MEDIUM:   ").append(medium).append("개\n");
        body.append("  - LOW:      ").append(low).append("개\n\n");
        body.append("자세한 결과와 수정안은 아래 화면에서 확인하세요:\n");
        body.append(RESULT_LINK_BASE).append(file.getFileSeq()).append("\n\n");
        body.append("ZeroCheck SBOM 팀 드림");
        return body.toString();
    }

    private long countSeverity(List<ScanResult> results, String severity) {
        return results.stream().filter(r -> severity.equalsIgnoreCase(r.getSeverity())).count();
    }

    // 응답·화면에는 주소 일부만 보여 준다 (jyouwe02@gmail.com → jy***@gmail.com)
    static String maskEmail(String email) {
        int at = email.indexOf('@');
        if (at <= 0) return "***";
        String local = email.substring(0, at);
        String visible = local.length() <= 2 ? local.substring(0, 1) : local.substring(0, 2);
        return visible + "***" + email.substring(at);
    }
}
