package com.safelink.backend.dto; // 엔티티에 모두 접근하지 않고 dto는 사용자에게 지금 필요한 정보만 넘겨주게 한다.

import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;
// 자 lombok이 무엇이냐 자바 코드가 간결해지게 해주는 도구!11
@Getter
@Setter
@NoArgsConstructor


public class ApiResponse {
    private boolean success;   // 성공 여부 (true/false)
    private String message;    // 사용자에게 보여줄 메시지
    private Object data;       // 응답에 추가로 담을 요약 데이터

    public ApiResponse(boolean success, String message) {
        this.success = success;
        this.message = message;
    }

    public ApiResponse(boolean success, String message, Object data) {
        this.success = success;
        this.message = message;
        this.data = data;
    }

}
//자 그래서 dto가 하는일이 머냐 백엔드에서 한걸 프론트에서 응답을 적는곳 프론트로 갈때 모든 엔티티 정보가 가면 안되니까 비번같은거 그래서 프론트가 필요한것만 준다
