package com.safelink.backend.service;

import com.safelink.backend.dto.ApiResponse;
import com.safelink.backend.entity.Member;
import com.safelink.backend.Repository.MemberRepository;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.security.crypto.password.PasswordEncoder;
import java.time.LocalDateTime;
import java.util.Optional;
import java.util.HashMap;
import java.util.Map;
import java.util.UUID; // ✅ UUID 도구 추가
// 여긴 이제 실제 로직이 있는 repo가 db조회하고 그 결과를 처리하는곳
@Service
public class MemberService {
    @Autowired
    private MemberRepository memberRepository;    // DB랑 대화하는 애
    @Autowired
    private PasswordEncoder passwordEncoder;      // 비번 암호화하는 애

    @Transactional
    public ApiResponse signUp(Member member) {
        if (memberRepository.findByMembId(member.getMembId()).isPresent()) {
            return new ApiResponse(false, "이미 존재하는 아이디입니다.");
        }

        // 🔥 [추가] 1. 랜덤 솔트 생성 (8자리)
        String salt = UUID.randomUUID().toString().substring(0, 8);
        member.setSalt(salt);

        // 🔥 [추가] 2. 비번 + 솔트 결합 후 암호화
        String combinedPassword = member.getMembPwd() + salt;
        String encodedPassword = passwordEncoder.encode(combinedPassword);
        member.setMembPwd(encodedPassword);

        member.setLgnFa(0);
        member.setStatCd("1");
        memberRepository.save(member);
        return new ApiResponse(true, member.getMembNm() + "님,  회원가입 성공!");
    }

    @Transactional
    public ApiResponse login(String membId, String rawPwd) {
        // 1. 아이디로 회원 찾기
        Member member = memberRepository.findByMembId(membId).orElse(null);

        if (member == null) {
            return new ApiResponse(false, "존재하지 않는 아이디입니다.");
        }

        // 2. 계정 잠금 상태 체크 (STAT_CD: 1=정상, 2=잠금)
        if ("2".equals(member.getStatCd())) {
            LocalDateTime lockTime = member.getLockDt();
            if (lockTime != null && lockTime.plusMinutes(10).isAfter(LocalDateTime.now())) {
                return new ApiResponse(false, "계정이 잠겨 있습니다. 10분 뒤에 다시 시도하세요.");
            } else {
                member.setStatCd("1");
                member.setLgnFa(0);
            }
        }

        // 🔥 [추가] 3. 로그인 시 (입력 비번 + DB의 솔트) 결합
        String salt = member.getSalt();
        String combinedPassword = rawPwd + salt;

        // 3. 비밀번호 확인 (결합된 비번으로 비교!)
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
            // 4. 실패 시 카운트 증가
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