package com.safelink.backend.exception;

import com.safelink.backend.dto.ApiResponse;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.MissingRequestHeaderException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

@RestControllerAdvice
public class GlobalExceptionHandler {

    // 남의 fileSeq에 접근하려 한 경우 (IDOR 시도) - 403
    @ExceptionHandler(FileAccessDeniedException.class)
    public ResponseEntity<ApiResponse> handleFileAccessDenied(FileAccessDeniedException e) {
        return ResponseEntity.status(HttpStatus.FORBIDDEN)
                .body(new ApiResponse(false, e.getMessage()));
    }

    // 수정 ZIP을 만들 수 없는 사유(수정 가능한 취약점 없음 등) - 400, 메시지를 그대로 보여준다.
    @ExceptionHandler(FixZipException.class)
    public ResponseEntity<ApiResponse> handleFixZip(FixZipException e) {
        return ResponseEntity.status(HttpStatus.BAD_REQUEST)
                .body(new ApiResponse(false, e.getMessage()));
    }

    // GitHub PR 생성 흐름에서 발생한, 사용자에게 그대로 보여줘도 되는 에러.
    @ExceptionHandler(GithubApiException.class)
    public ResponseEntity<ApiResponse> handleGithubApiException(GithubApiException e) {
        return ResponseEntity.status(HttpStatus.BAD_REQUEST)
                .body(new ApiResponse(false, e.getMessage()));
    }

    // GitHub PAT 헤더(X-GitHub-Token)를 안 보내고 호출한 경우.
    @ExceptionHandler(MissingRequestHeaderException.class)
    public ResponseEntity<ApiResponse> handleMissingHeader(MissingRequestHeaderException e) {
        return ResponseEntity.status(HttpStatus.BAD_REQUEST)
                .body(new ApiResponse(false, "필요한 요청 헤더가 없습니다: " + e.getHeaderName()));
    }
}
