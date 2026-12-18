package com.safelink.backend.service;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class ApiTokenServiceTest {

    @Test
    void tokenHasPrefixAndIsRandom() {
        String a = ApiTokenService.generateRawToken();
        String b = ApiTokenService.generateRawToken();
        assertTrue(a.startsWith("zcs_"));
        assertEquals(4 + 64, a.length());
        assertNotEquals(a, b);
    }

    @Test
    void hashIsDeterministicSha256HexAndNotTheRawToken() {
        String raw = "zcs_abc";
        String h1 = ApiTokenService.hash(raw);
        assertEquals(h1, ApiTokenService.hash(raw));
        assertEquals(64, h1.length());
        assertNotEquals(raw, h1);
        assertNotEquals(h1, ApiTokenService.hash("zcs_abd"));
    }
}
