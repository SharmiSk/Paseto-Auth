package com.pasetoauth.paseto;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.annotation.PostConstruct;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import org.paseto4j.commons.SecretKey;
import org.paseto4j.commons.Version;
import org.paseto4j.version4.Paseto;
import org.springframework.stereotype.Service;

@Service
public class PasetoService {

    private static final TypeReference<Map<String, Object>> MAP_TYPE = new TypeReference<>() {};

    private final PasetoProperties properties;
    private final ObjectMapper objectMapper;
    private SecretKey pasetoSecretKey;

    public PasetoService(PasetoProperties properties, ObjectMapper objectMapper) {
        this.properties = properties;
        this.objectMapper = objectMapper;
    }

    @PostConstruct
    void initKey() {
        String encoded = properties.getSecretKey();
        if (encoded == null || encoded.isBlank()) {
            throw new IllegalStateException(
                    "paseto.local.secret-key is not set. "
                            + "Set PASETO_LOCAL_SECRET_KEY or paseto.local.secret-key to a Base64-encoded 32-byte value.");
        }
        byte[] keyBytes = decodeKey(encoded.trim());
        if (keyBytes.length != 32) {
            throw new IllegalStateException(
                    "PASETO local key must decode to exactly 32 bytes; got " + keyBytes.length);
        }
        this.pasetoSecretKey = new SecretKey(keyBytes, Version.V4);
    }

    /**
     * Creates a v4.local token whose payload is a JSON object: merged {@code claims} plus {@code sub} = {@code subject}.
     */
    public String generateToken(Map<String, Object> claims, String subject) {
        try {
            Map<String, Object> payload = new LinkedHashMap<>();
            if (claims != null) {
                payload.putAll(claims);
            }
            payload.put("sub", subject);
            String json = objectMapper.writeValueAsString(payload);
            return Paseto.encrypt(pasetoSecretKey, json, "");
        } catch (Exception e) {
            throw new IllegalStateException("Failed to build PASETO token", e);
        }
    }

    /**
     * Decrypts and parses the token payload. Throws {@link AuthenticationException} if the token is invalid,
     * tampered with, not yet valid ({@code nbf}), or expired ({@code exp}).
     */
    public Map<String, Object> validateToken(String token) {
        String json;
        try {
            json = Paseto.decrypt(pasetoSecretKey, token, "");
        } catch (RuntimeException e) {
            throw new AuthenticationException("Invalid or tampered PASETO token", e);
        }
        Map<String, Object> claims;
        try {
            claims = objectMapper.readValue(json, MAP_TYPE);
        } catch (Exception e) {
            throw new AuthenticationException("Token payload is not valid JSON object", e);
        }
        assertTemporalClaims(claims);
        return claims;
    }

    private void assertTemporalClaims(Map<String, Object> claims) {
        Instant now = Instant.now();
        Object nbf = claims.get("nbf");
        if (nbf != null) {
            Instant notBefore = parseClaimInstant("nbf", nbf);
            if (now.isBefore(notBefore)) {
                throw new AuthenticationException("Token not yet valid (nbf)");
            }
        }
        Object exp = claims.get("exp");
        if (exp != null) {
            Instant expiry = parseClaimInstant("exp", exp);
            if (!now.isBefore(expiry)) {
                throw new AuthenticationException("Token expired");
            }
        }
    }

    private static Instant parseClaimInstant(String name, Object value) {
        if (value instanceof Number) {
            long epochSeconds = ((Number) value).longValue();
            return Instant.ofEpochSecond(epochSeconds);
        }
        if (value instanceof String) {
            try {
                return Instant.parse((String) value);
            } catch (DateTimeParseException e) {
                throw new AuthenticationException("Invalid " + name + " claim: not a valid ISO-8601 instant", e);
            }
        }
        throw new AuthenticationException("Invalid " + name + " claim: expected string or number");
    }

    /**
     * Accepts standard Base64 and URL-safe Base64 (with or without padding).
     */
    private static byte[] decodeKey(String encoded) {
        String normalized = encoded.replace('-', '+').replace('_', '/');
        int pad = (4 - normalized.length() % 4) % 4;
        normalized = normalized + "=".repeat(pad);
        try {
            return Base64.getDecoder().decode(normalized);
        } catch (IllegalArgumentException e) {
            throw new IllegalStateException("paseto.local.secret-key is not valid Base64", e);
        }
    }
}
