package com.safelink.backend.exception;

// GitHub 연동 중 발생한, 사용자에게 그대로 보여줘도 되는 에러 메시지를 담는다.
// (원인 상세/스택트레이스는 서버 로그로만 남기고, 이 메시지는 항상 한국어 안내문이어야 한다.
//  PAT 토큰 값은 어떤 경우에도 이 메시지에 담기지 않는다.)
public class GithubApiException extends RuntimeException {
    public GithubApiException(String message) {
        super(message);
    }

    public GithubApiException(String message, Throwable cause) {
        super(message, cause);
    }
}
