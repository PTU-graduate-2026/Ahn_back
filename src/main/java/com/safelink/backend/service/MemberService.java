package com.safelink.backend.service;
import com.safelink.backend.dto.ApiResponse;
import com.safelink.backend.entity.Member;
import com.safelink.backend.Repository.MemberRepository;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.security.crypto.password.PasswordEncoder;
import java.time.LocalDateTime; // 추가됨!
import java.util.Optional;

@Service
public class MemberService {
    @Autowired
    private MemberRepository memberRepository;    //DB랑 대화하는애
    @Autowired
    private PasswordEncoder passwordEncoder;   // 비번 암호화하는 애

    @Transactional // 어노테아션을 정해 한 묶음으로 처리
    public ApiResponse signUp(Member member) {
        if (memberRepository.findByMembId(member.getMembId()).isPresent()) {
            return new ApiResponse(false, "이미 존재하는 아이디입니다.");
        }
        // 🔥 2. 비번 암호화 (추가!)
        // member에서 꺼낸 'password123'을 '$2a$10$...' 같은 외계어로 바꿉니다.
        String encodedPassword = passwordEncoder.encode(member.getMembPwd()); //db에 복잡한 암호로 바꾼다
        member.setMembPwd(encodedPassword);

        member.setLgnFa(0);
        member.setStatCd("1"); // 1글자로 수정 (아까 에러 방지)
        memberRepository.save(member);
        return new ApiResponse(true, member.getMembNm() + "님, 회원가입 성공!");
    }

    @Transactional
    public ApiResponse login(String membId, String rawPwd) {
        // 1. 아이디로 회원 찾기
        Member member = memberRepository.findByMembId(membId)
                .orElse(null); // 찾아서 없으면 null 반환

        if (member == null) {
            return new ApiResponse(false, "존재하지 않는 아이디입니다.");
        }

        // 2. 계정 잠금 상태 체크 (STAT_CD: 1=정상, 2=잠금)
        if ("2".equals(member.getStatCd())) {
            LocalDateTime lockTime = member.getLockDt();
            // 현재 시간과 잠긴 시간 비교 (10분 차이)
            if (lockTime != null && lockTime.plusMinutes(10).isAfter(LocalDateTime.now())) {
                return new ApiResponse(false, "계정이 잠겨 있습니다. 10분 뒤에 다시 시도하세요.");
            } else {
                // 10분이 지났으면 잠금 해제
                member.setStatCd("1");
                member.setLgnFa(0);
            }
        }

        // 3. 비밀번호 확인
        if (passwordEncoder.matches(rawPwd, member.getMembPwd())) {
            // 성공 시 실패 횟수 초기화 및 상태 정상화
            member.setLgnFa(0);
            member.setStatCd("1");
            member.setLockDt(null); // 잠금 시간도 비워주는 게 깔끔합니다!
            memberRepository.save(member); // DB에 반영
            return new ApiResponse(true, member.getMembNm() + "님, 로그인 성공!");
        }else {
            // 4. 실패 시 카운트 증가
            int failCount = member.getLgnFa() + 1;
            member.setLgnFa(failCount);

            if (failCount >= 5) {
                member.setStatCd("2"); // 계정 잠금
                member.setLockDt(LocalDateTime.now()); // 잠금 시간 기록
                memberRepository.save(member);
                return new ApiResponse(false, "5회 실패로 계정이 10분간 잠깁니다.");
            }

            memberRepository.save(member); // 실패 횟수 DB에 저장
            return new ApiResponse(false, "비밀번호가 틀렸습니다. (실패 횟수: " + failCount + ")");
        }
    }
}