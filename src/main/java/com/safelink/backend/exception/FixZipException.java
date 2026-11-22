package com.safelink.backend.exception;

// 수정 ZIP을 만들 수 없는 "사용자 입력/데이터" 사유(ZIP이 아님, 수정 가능한 취약점 없음 등).
// 메시지를 그대로 사용자에게 보여줘도 되는 경우에만 쓴다. GlobalExceptionHandler가 400으로 변환한다.
public class FixZipException extends RuntimeException {
    public FixZipException(String message) {
        super(message);
    }
}
