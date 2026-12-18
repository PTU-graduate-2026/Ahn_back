package com.safelink.backend.service;

import com.safelink.backend.Repository.ApiTokenRepository;
import com.safelink.backend.entity.ApiToken;
import com.safelink.backend.exception.FileAccessDeniedException;
import com.safelink.backend.exception.FixZipException;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.LocalDateTime;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.stream.Collectors;

@Service
public class ApiTokenService {

    static final String PREFIX = "zcs_";
    private static final int MAX_TOKENS_PER_MEMBER = 10;
    private static final SecureRandom RANDOM = new SecureRandom();

    @Autowired
    private ApiTokenRepository apiTokenRepository;

    /** 발급. 원문 토큰은 이 응답에서만 볼 수 있다. */
    public Map<String, Object> issue(Long membSeq, String name) {
        String tokenName = name == null ? "" : name.trim();
        if (tokenName.isEmpty() || tokenName.length() > 50) {
            throw new FixZipException("토큰 이름은 1~50자로 입력해주세요.");
        }
        if (apiTokenRepository.countByMembSeq(membSeq) >= MAX_TOKENS_PER_MEMBER) {
            throw new FixZipException("토큰은 최대 " + MAX_TOKENS_PER_MEMBER + "개까지 만들 수 있습니다. 안 쓰는 토큰을 먼저 삭제해주세요.");
        }
        String raw = generateRawToken();
        ApiToken token = new ApiToken();
        token.setMembSeq(membSeq);
        token.setTokenNm(tokenName);
        token.setTokenHash(hash(raw));
        token.setTokenPrefix(raw.substring(0, 8));
        apiTokenRepository.save(token);

        Map<String, Object> data = toView(token);
        data.put("token", raw);
        return data;
    }

    public List<Map<String, Object>> list(Long membSeq) {
        return apiTokenRepository.findByMembSeqOrderByCreatedDtDesc(membSeq).stream()
                .map(this::toView)
                .collect(Collectors.toList());
    }

    public void revoke(Long membSeq, Long tokenSeq) {
        ApiToken token = apiTokenRepository.findById(tokenSeq)
                .orElseThrow(() -> new FileAccessDeniedException("토큰을 찾을 수 없습니다."));
        if (!token.getMembSeq().equals(membSeq)) {
            throw new FileAccessDeniedException("본인 토큰만 삭제할 수 있습니다.");
        }
        apiTokenRepository.delete(token);
    }

    /** 요청 헤더의 토큰으로 회원을 찾는다. 없거나 폐기된 토큰이면 empty. */
    public Optional<Long> authenticate(String rawToken) {
        if (rawToken == null || !rawToken.startsWith(PREFIX)) {
            return Optional.empty();
        }
        return apiTokenRepository.findByTokenHash(hash(rawToken)).map(token -> {
            token.setLastUsedDt(LocalDateTime.now());
            apiTokenRepository.save(token);
            return token.getMembSeq();
        });
    }

    private Map<String, Object> toView(ApiToken token) {
        Map<String, Object> view = new LinkedHashMap<>();
        view.put("tokenSeq", token.getTokenSeq());
        view.put("name", token.getTokenNm());
        view.put("prefix", token.getTokenPrefix());
        view.put("createdDt", token.getCreatedDt());
        view.put("lastUsedDt", token.getLastUsedDt());
        return view;
    }

    static String generateRawToken() {
        byte[] bytes = new byte[32];
        RANDOM.nextBytes(bytes);
        StringBuilder sb = new StringBuilder(PREFIX);
        for (byte b : bytes) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }

    static String hash(String raw) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(raw.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder();
            for (byte b : digest) {
                sb.append(String.format("%02x", b));
            }
            return sb.toString();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
