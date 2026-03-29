package com.pasetoauth.auth;

import com.pasetoauth.api.dto.LoginResponse;
import com.pasetoauth.paseto.AuthenticationException;
import com.pasetoauth.paseto.PasetoService;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import org.springframework.stereotype.Service;

@Service
public class AuthService {

    private final AuthProperties authProperties;
    private final PasetoService pasetoService;

    public AuthService(AuthProperties authProperties, PasetoService pasetoService) {
        this.authProperties = authProperties;
        this.pasetoService = pasetoService;
    }

    public LoginResponse login(String username, String password) {
        AuthProperties.Demo demo = authProperties.getDemo();
        if (!demo.getUsername().equals(username) || !demo.getPassword().equals(password)) {
            throw new AuthenticationException("Invalid username or password");
        }
        return issueTokens(username, demo.getRole());
    }

    public LoginResponse refresh(String refreshToken) {
        Map<String, Object> claims = pasetoService.validateToken(refreshToken);
        Object typ = claims.get("typ");
        if (typ == null || !"refresh".equalsIgnoreCase(String.valueOf(typ))) {
            throw new AuthenticationException("Not a refresh token");
        }
        Object sub = claims.get("sub");
        if (sub == null) {
            throw new AuthenticationException("Refresh token missing subject");
        }
        String role = String.valueOf(claims.getOrDefault("role", authProperties.getDemo().getRole()));
        return issueTokens(String.valueOf(sub), role);
    }

    private LoginResponse issueTokens(String subject, String role) {
        Instant now = Instant.now();
        Instant accessExpiry = now.plus(authProperties.getAccessTokenTtl());
        Map<String, Object> accessClaims = new LinkedHashMap<>();
        accessClaims.put("typ", "access");
        accessClaims.put("role", role);
        accessClaims.put("exp", accessExpiry.toString());

        Instant refreshExpiry = now.plus(authProperties.getRefreshTokenTtl());
        Map<String, Object> refreshClaims = new LinkedHashMap<>();
        refreshClaims.put("typ", "refresh");
        refreshClaims.put("role", role);
        refreshClaims.put("exp", refreshExpiry.toString());

        String access = pasetoService.generateToken(accessClaims, subject);
        String refresh = pasetoService.generateToken(refreshClaims, subject);
        return new LoginResponse(access, refresh, authProperties.getAccessTokenTtl().toSeconds());
    }
}
