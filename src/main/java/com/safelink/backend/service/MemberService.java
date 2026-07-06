package com.safelink.backend.service;

import com.safelink.backend.dto.ApiResponse;
import com.safelink.backend.entity.Member;
import com.safelink.backend.Repository.MemberRepository;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.web.client.RestTemplate;
import java.time.LocalDateTime;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

@Service
public class MemberService {
    @Autowired
    private MemberRepository memberRepository;
    @Autowired
    private PasswordEncoder passwordEncoder;

    @Transactional
    public ApiResponse signUp(Member member) {
        if (memberRepository.findByMembId(member.getMembId()).isPresent()) {
            return new ApiResponse(false, "이미 존재하는 아이디입니다.");
        }
        String salt = UUID.randomUUID().toString().substring(0, 8);
        member.setSalt(salt);
        String combinedPassword = member.getMembPwd() + salt;
        String encodedPassword = passwordEncoder.encode(combinedPassword);
        member.setMembPwd(encodedPassword);
        member.setLgnFa(0);
        member.setStatCd("1");
        memberRepository.save(member);
        return new ApiResponse(true, member.getMembNm() + "님,  회원가입 성공!");
    }

    @Transactional
    public ApiResponse googleLogin(String idToken) {
        try {
            RestTemplate restTemplate = new RestTemplate();
            String url = "https://oauth2.googleapis.com/tokeninfo?id_token=" + idToken;
            Map<String, String> tokenInfo = restTemplate.getForObject(url, Map.class);

            if (tokenInfo == null || tokenInfo.get("email") == null) {
                return new ApiResponse(false, "유효하지 않은 Google 토큰입니다.");
            }

            String email = tokenInfo.get("email");
            String name = tokenInfo.getOrDefault("name", email.split("@")[0]);

            Member member = memberRepository.findByMembId(email).orElseGet(() -> {
                Member m = new Member();
                m.setMembId(email);
                m.setMembNm(name);
                m.setMembEmail(email);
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
            return new ApiResponse(false, "Google 로그인 실패: " + e.getMessage());
        }
    }

    public ApiResponse findId(String membNm, String membEmail) {
        Optional<Member> memberOpt = memberRepository.findFirstByMembNmAndMembEmail(membNm, membEmail);
        if (memberOpt.isEmpty()) {
            return new ApiResponse(false, "일치하는 회원 정보가 없습니다.");
        }
        Map<String, Object> data = new HashMap<>();
        data.put("membId", memberOpt.get().getMembId());
        return new ApiResponse(true, "아이디를 찾았습니다.", data);
    }

    @Transactional
    public ApiResponse login(String membId, String rawPwd) {
        Member member = memberRepository.findByMembId(membId).orElse(null);
        if (member == null) {
            return new ApiResponse(false, "존재하지 않는 아이디입니다.");
        }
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
            Map<String, Object> data = new HashMap<>();
            data.put("membSeq", member.getMembSeq());
            data.put("membId", member.getMembId());
            data.put("membNm", member.getMembNm());
            return new ApiResponse(true, member.getMembNm() + "님, 로그인 성공!", data);
        } else {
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
    }
}