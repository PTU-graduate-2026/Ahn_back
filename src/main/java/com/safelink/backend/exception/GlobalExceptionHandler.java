package com.safelink.backend.exception;

import com.safelink.backend.dto.ApiResponse;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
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
}
