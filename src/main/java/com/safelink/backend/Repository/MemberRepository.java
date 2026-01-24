package com.safelink.backend.Repository; // 패키지 이름은 리더님 상황에 맞게!

import com.safelink.backend.entity.Member;
import org.springframework.data.jpa.repository.JpaRepository;
import java.util.Optional;

// ★ class가 아니라 interface여야 합니다!
// ★ <Member, String>이 빠지면 save, findByMembId를 못 씁니다.
public interface MemberRepository extends JpaRepository<Member, String> {
    Optional<Member> findByMembId(String membId);
}
