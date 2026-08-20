package com.safelink.backend.exception;

// fileSeq가 존재하긴 하지만 로그인한 회원 소유가 아닐 때 던지는 예외.
// GlobalExceptionHandler가 이걸 403으로 변환한다.
public class FileAccessDeniedException extends RuntimeException {
    public FileAccessDeniedException(String message) {
        super(message);
    }
}
