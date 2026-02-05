package com.safelink.backend.dto; // 엔티티에 모두 접근하지 않고 dto는 사용자에게 지금 필요한 정보만 넘겨주게 한다.

import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
public class ApiResponse {
    private boolean success;   // 성공 여부 (true/false)
    private String message;    // 사용자에게 보여줄 메시지
}