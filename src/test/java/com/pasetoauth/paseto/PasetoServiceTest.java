package com.pasetoauth.paseto;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.time.Instant;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;

import com.pasetoauth.PasetoLocalAuthApplication;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;

@SpringBootTest(classes = {PasetoLocalAuthApplication.class})
class PasetoServiceTest {

    @Autowired
    private PasetoService pasetoService;

    @Test
    void generateThenValidate_roundTrip() {
        Map<String, Object> claims = new LinkedHashMap<>();
        claims.put("role", "user");
        claims.put("exp", Instant.now().plusSeconds(3600).toString());

        String token = pasetoService.generateToken(claims, "user-42");
        Map<String, Object> parsed = pasetoService.validateToken(token);

        assertThat(parsed.get("sub")).isEqualTo("user-42");
        assertThat(parsed.get("role")).isEqualTo("user");
        assertThat(parsed).containsKey("exp");
    }

    @Test
    void validateToken_rejectsTamperedCiphertext() {
        String token = pasetoService.generateToken(Map.of(), "subj");
        String tampered = token.substring(0, token.length() - 4) + "XXXX";

        assertThatThrownBy(() -> pasetoService.validateToken(tampered))
                .isInstanceOf(AuthenticationException.class)
                .hasMessageContaining("Invalid or tampered");
    }

    @Test
    void validateToken_rejectsExpiredToken() {
        Map<String, Object> claims = new LinkedHashMap<>();
        claims.put("exp", Instant.now().minusSeconds(60).toString());

        String token = pasetoService.generateToken(claims, "user-1");

        assertThatThrownBy(() -> pasetoService.validateToken(token))
                .isInstanceOf(AuthenticationException.class)
                .hasMessageContaining("expired");
    }

    @Test
    void validateToken_rejectsTokenEncryptedWithAnotherKey() {
        byte[] otherRaw = new byte[32];
        for (int i = 0; i < 32; i++) {
            otherRaw[i] = (byte) (i + 1);
        }
        PasetoProperties otherProps = new PasetoProperties();
        otherProps.setSecretKey(Base64.getEncoder().encodeToString(otherRaw));
        PasetoService otherService = new PasetoService(otherProps, new ObjectMapper());
        otherService.initKey();

        String token = otherService.generateToken(Map.of(), "other");

        assertThatThrownBy(() -> pasetoService.validateToken(token))
                .isInstanceOf(AuthenticationException.class)
                .hasMessageContaining("Invalid or tampered");
    }
}
