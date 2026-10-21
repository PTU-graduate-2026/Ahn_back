package com.safelink.backend.Repository; // 패키지 이름은 리더님 상황에 맞게!

import com.safelink.backend.entity.Member;
import org.springframework.data.jpa.repository.JpaRepository;
import java.util.Optional;

// ★ class가 아니라 interface여야 합니다!
// ★ <Member, String>이 빠지면 save, findByMembId를 못 씁니다.
//repo는 이제 여기서 짠 자바 메서드를 sql이 이해할수 있게끔 한거
public interface MemberRepository extends JpaRepository<Member, String> {
    Optional<Member> findByMembId(String membId);
    Optional<Member> findFirstByMembEmail(String membEmail); // 추가
    boolean existsByMembEmailIgnoreCase(String membEmail); // 회원가입 시 이메일 중복 검사 (대소문자 무시)
    Optional<Member> findFirstByMembEmailOrderByMembSeqDesc(String membEmail);
    Optional<Member> findFirstByMembNmAndMembEmail(String membNm, String membEmail);
    Optional<Member> findByMembSeq(Long membSeq);
    boolean existsByMembSeq(Long membSeq); // 탈퇴한 회원의 남은 세션을 막을 때 사용 (AuthInterceptor)
}
//자 여기는 이제 그 엔티티쪽 Member를 전부 가져오라는건데 그중에서 membId라는 키를 줘서 가져오는거 다른애도 있지만 보통 membid가 유일해서