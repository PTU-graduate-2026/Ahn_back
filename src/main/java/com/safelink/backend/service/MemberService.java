package com.safelink.backend.service;

import com.safelink.backend.dto.ApiResponse;
import com.safelink.backend.dto.SignupRequest;
import com.safelink.backend.entity.Member;
import com.safelink.backend.Repository.MemberRepository;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.web.client.RestTemplate;
import java.time.LocalDateTime;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

@Service
public class MemberService {
    @Autowired
    private MemberRepository memberRepository;
    @Autowired
    private PasswordEncoder passwordEncoder;

    // 프론트(VITE_GOOGLE_CLIENT_ID)와 동일한 Google OAuth 클라이언트 ID.
    // ID 토큰의 aud 클레임이 이 값과 일치하는지 검증하는 데 쓴다.
    @Value("${google.client-id:}")
    private String googleClientId;

    private static final Set<String> GOOGLE_ISSUERS =
            Set.of("accounts.google.com", "https://accounts.google.com");

    private static final int MIN_PASSWORD_LENGTH = 8;

    @Transactional
    public ApiResponse signUp(SignupRequest request) {
        String membId = request.getMembId() == null ? "" : request.getMembId().trim();
        String rawPwd = request.getMembPwd();
        String membNm = request.getMembNm() == null ? "" : request.getMembNm().trim();
        String membEmail = request.getMembEmail() == null ? "" : request.getMembEmail().trim();

        if (membId.isBlank() || rawPwd == null || rawPwd.isBlank()
                || membNm.isBlank() || membEmail.isBlank()) {
            return new ApiResponse(false, "모든 정보를 입력해주세요.");
        }

        if (rawPwd.length() < MIN_PASSWORD_LENGTH) {
            return new ApiResponse(false, "비밀번호는 " + MIN_PASSWORD_LENGTH + "자 이상이어야 합니다.");
        }

        if (memberRepository.findByMembId(membId).isPresent()) {
            return new ApiResponse(false, "이미 존재하는 아이디입니다.");
        }

        // 같은 이메일로 여러 계정이 생기면 아이디 찾기/비밀번호 재설정이 어느 계정을 가리키는지 모호해진다.
        // (DB에는 MEMB_EMAIL 유일 제약이 없고 기존 중복 데이터가 있어, 우선 가입 단계에서만 코드로 막는다.)
        if (memberRepository.existsByMembEmailIgnoreCase(membEmail)) {
            return new ApiResponse(false, "이미 사용 중인 이메일입니다.");
        }

        // 서버에서 새 엔티티를 직접 생성한다. 클라이언트가 보낸 값 중 신뢰하는 건 위 4개뿐이고,
        // membSeq/salt/membPwd/lgnFa/statCd/lockDt 등은 절대 클라이언트 입력을 반영하지 않는다.
        String salt = UUID.randomUUID().toString().substring(0, 8);
        Member member = new Member();
        member.setMembId(membId);
        member.setMembNm(membNm);
        member.setMembEmail(membEmail);
        member.setSalt(salt);
        member.setMembPwd(passwordEncoder.encode(rawPwd + salt));
        member.setLgnFa(0);
        member.setStatCd("1");
        // membSeq는 건드리지 않음 → null → JPA가 IDENTITY 전략으로 새 행 insert

        memberRepository.save(member);
        return new ApiResponse(true, member.getMembNm() + "님, 회원가입 성공!");
    }

    // Google ID 토큰 검증 결과. 성공이면 tokenInfo가, 실패면 error(사용자에게 보여줄 응답)가 채워진다.
    // 구글 로그인과 회원 탈퇴 본인확인이 같은 검증을 쓰도록 분리했다.
    private record GoogleVerification(Map<String, String> tokenInfo, ApiResponse error) {
    }

    private GoogleVerification verifyGoogleToken(String idToken) {
        if (idToken == null || idToken.isBlank()) {
            return new GoogleVerification(null, new ApiResponse(false, "Google 토큰이 없습니다."));
        }
        if (googleClientId == null || googleClientId.isBlank()) {
            // 검증 기준(aud)이 없으면 어떤 토큰이든 통과시키게 되므로 fail-closed.
            return new GoogleVerification(null, new ApiResponse(false, "서버에 Google 클라이언트 ID가 설정되지 않았습니다."));
        }

        Map<String, String> tokenInfo;
        try {
            RestTemplate restTemplate = new RestTemplate();
            String url = "https://oauth2.googleapis.com/tokeninfo?id_token=" + idToken;
            @SuppressWarnings("unchecked")
            Map<String, String> info = restTemplate.getForObject(url, Map.class);
            tokenInfo = info;
        } catch (Exception e) {
            // tokeninfo는 서명 불일치/만료 토큰에 대해 4xx를 반환한다 → 여기로 온다.
            return new GoogleVerification(null, new ApiResponse(false, "유효하지 않은 Google 토큰입니다."));
        }

        ApiResponse invalidReason = validateGoogleTokenInfo(tokenInfo);
        if (invalidReason != null) {
            return new GoogleVerification(null, invalidReason);
        }
        return new GoogleVerification(tokenInfo, null);
    }

    @Transactional
    public ApiResponse googleLogin(String idToken) {
        try {
            GoogleVerification verification = verifyGoogleToken(idToken);
            if (verification.error() != null) {
                return verification.error();
            }
            Map<String, String> tokenInfo = verification.tokenInfo();

            String verifiedEmail = tokenInfo.get("email");
            String name = tokenInfo.getOrDefault("name", verifiedEmail.split("@")[0]);

            Member member = memberRepository.findByMembId(verifiedEmail).orElseGet(() -> {
                Member m = new Member();
                m.setMembId(verifiedEmail);
                m.setMembNm(name);
                m.setMembEmail(verifiedEmail);
                String salt = UUID.randomUUID().toString().substring(0, 8);
                m.setSalt(salt);
                m.setMembPwd(passwordEncoder.encode(UUID.randomUUID().toString() + salt));
                m.setLgnFa(0);
                m.setStatCd("1");
                return memberRepository.save(m);
            });

            Map<String, Object> data = new HashMap<>();
            data.put("membSeq", member.getMembSeq());
            data.put("membId", member.getMembId());
            data.put("membNm", member.getMembNm());

            return new ApiResponse(true, member.getMembNm() + "님, Google 로그인 성공!", data);

        } catch (Exception e) {
            // 내부 예외 원문은 노출하지 않는다.
            return new ApiResponse(false, "Google 로그인에 실패했습니다.");
        }
    }

    // Google tokeninfo 응답을 검증한다. 문제가 있으면 실패 ApiResponse, 정상이면 null.
    private ApiResponse validateGoogleTokenInfo(Map<String, String> tokenInfo) {
        if (tokenInfo == null) {
            return new ApiResponse(false, "유효하지 않은 Google 토큰입니다.");
        }
        // 1. aud: 이 토큰이 우리 앱(클라이언트 ID)을 위해 발급됐는지.
        //    이게 없으면 다른 사이트용으로 발급된 Google 토큰을 그대로 재생(replay)해
        //    해당 이메일 사용자로 로그인할 수 있다.
        if (!googleClientId.equals(tokenInfo.get("aud"))) {
            return new ApiResponse(false, "이 애플리케이션을 위한 Google 토큰이 아닙니다.");
        }
        // 2. iss: 발급자가 실제 Google인지.
        if (!GOOGLE_ISSUERS.contains(tokenInfo.get("iss"))) {
            return new ApiResponse(false, "유효하지 않은 Google 토큰 발급자입니다.");
        }
        // 3. exp: 만료 여부 (tokeninfo가 이미 거르지만 방어적으로 재확인).
        if (!isFutureEpochSeconds(tokenInfo.get("exp"))) {
            return new ApiResponse(false, "만료된 Google 토큰입니다.");
        }
        // 4. email + email_verified: 이메일 소유가 Google에서 검증됐는지.
        String email = tokenInfo.get("email");
        if (email == null || email.isBlank()
                || !"true".equalsIgnoreCase(tokenInfo.get("email_verified"))) {
            return new ApiResponse(false, "이메일이 확인되지 않은 Google 계정입니다.");
        }
        return null;
    }

    private boolean isFutureEpochSeconds(String value) {
        if (value == null) {
            return false;
        }
        try {
            return Long.parseLong(value.trim()) > System.currentTimeMillis() / 1000L;
        } catch (NumberFormatException e) {
            return false;
        }
    }

    public ApiResponse findId(String membNm, String membEmail) {
        Optional<Member> memberOpt = memberRepository.findFirstByMembNmAndMembEmail(membNm, membEmail);
        if (memberOpt.isEmpty()) {
            return new ApiResponse(false, "일치하는 회원 정보가 없습니다.");
        }
        // 로그인 ID 원문을 그대로 주면 이름+이메일만 알면 남의 계정 ID를 알아낼 수 있다.
        // 마스킹해서 "본인 확인용"으로만 쓰이도록 한다. (예: te*******23, vi****@gmail.com)
        Map<String, Object> data = new HashMap<>();
        data.put("membId", maskLoginId(memberOpt.get().getMembId()));
        return new ApiResponse(true, "아이디를 찾았습니다.", data);
    }

    // 로그인 ID를 마스킹한다. 이메일 형식이면 도메인은 남기고 로컬 파트만 가린다.
    private String maskLoginId(String id) {
        if (id == null || id.isBlank()) {
            return "";
        }
        int at = id.indexOf('@');
        if (at > 0) {
            return maskSegment(id.substring(0, at)) + id.substring(at);
        }
        return maskSegment(id);
    }

    private String maskSegment(String s) {
        int len = s.length();
        if (len <= 3) {
            return s.charAt(0) + "*".repeat(Math.max(len - 1, 1));
        }
        if (len <= 6) {
            return s.substring(0, 2) + "*".repeat(len - 2);
        }
        return s.substring(0, 2) + "*".repeat(len - 4) + s.substring(len - 2);
    }

    @Transactional
    public ApiResponse login(String membId, String rawPwd) {
        Member member = memberRepository.findByMembId(membId).orElse(null);
        if (member == null) {
            return new ApiResponse(false, "존재하지 않는 아이디입니다.");
        }
        ApiResponse passwordFailure = checkPasswordWithLock(member, rawPwd);
        if (passwordFailure != null) {
            return passwordFailure;
        }
        Map<String, Object> data = new HashMap<>();
        data.put("membSeq", member.getMembSeq());
        data.put("membId", member.getMembId());
        data.put("membNm", member.getMembNm());
        return new ApiResponse(true, member.getMembNm() + "님, 로그인 성공!", data);
    }

    // 비밀번호 확인 + 5회 실패 시 10분 잠금. 맞으면 null, 틀리거나 잠겨 있으면 실패 응답.
    // 로그인과 회원 탈퇴 본인확인이 같이 써서, 탈퇴 API로 비밀번호를 무제한 대입하는 우회로가 없게 한다.
    private ApiResponse checkPasswordWithLock(Member member, String rawPwd) {
        if ("2".equals(member.getStatCd())) {
            LocalDateTime lockTime = member.getLockDt();
            if (lockTime != null && lockTime.plusMinutes(10).isAfter(LocalDateTime.now())) {
                return new ApiResponse(false, "계정이 잠겨 있습니다. 10분 뒤에 다시 시도하세요.");
            } else {
                member.setStatCd("1");
                member.setLgnFa(0);
            }
        }
        String salt = member.getSalt();
        String combinedPassword = rawPwd + salt;
        if (passwordEncoder.matches(combinedPassword, member.getMembPwd())) {
            member.setLgnFa(0);
            member.setStatCd("1");
            member.setLockDt(null);
            memberRepository.save(member);
            return null;
        }
        int failCount = member.getLgnFa() + 1;
        member.setLgnFa(failCount);
        if (failCount >= 5) {
            member.setStatCd("2");
            member.setLockDt(LocalDateTime.now());
            memberRepository.save(member);
            return new ApiResponse(false, "5회 실패로 계정이 10분간 잠깁니다.");
        }
        memberRepository.save(member);
        return new ApiResponse(false, "비밀번호가 틀렸습니다. (실패 횟수: " + failCount + ")");
    }

    // 회원 탈퇴 전 본인확인. 비밀번호 또는 Google 로그인(구글로 가입한 계정은 비밀번호가 없음) 중 하나로 확인한다.
    // 확인되면 null, 아니면 실패 응답.
    @Transactional
    public ApiResponse verifyIdentityForWithdraw(Member member, String rawPwd, String googleIdToken) {
        if (rawPwd != null && !rawPwd.isBlank()) {
            return checkPasswordWithLock(member, rawPwd);
        }
        if (googleIdToken != null && !googleIdToken.isBlank()) {
            GoogleVerification verification = verifyGoogleToken(googleIdToken);
            if (verification.error() != null) {
                return verification.error();
            }
            // 구글이 확인해 준 이메일이 이 계정의 이메일과 같아야 본인으로 인정한다.
            String verifiedEmail = verification.tokenInfo().get("email");
            if (member.getMembEmail() == null || !member.getMembEmail().equalsIgnoreCase(verifiedEmail)) {
                return new ApiResponse(false, "이 계정에 등록된 이메일의 Google 계정으로 확인해주세요.");
            }
            return null;
        }
        return new ApiResponse(false, "비밀번호를 입력하거나 Google 계정으로 본인확인을 해주세요.");
    }
}