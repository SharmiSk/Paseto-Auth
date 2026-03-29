package com.pasetoauth.auth;

import com.pasetoauth.api.dto.LoginResponse;
import com.pasetoauth.paseto.AuthenticationException;
import com.pasetoauth.paseto.PasetoService;
import com.pasetoauth.persistence.AppUser;
import com.pasetoauth.persistence.StoredRefreshToken;
import com.pasetoauth.persistence.StoredRefreshTokenRepository;
import com.pasetoauth.persistence.UserAccountRepository;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class AuthService {

    private static final Logger log = LoggerFactory.getLogger(AuthService.class);

    private final AuthProperties authProperties;
    private final PasetoService pasetoService;
    private final UserAccountRepository userAccountRepository;
    private final StoredRefreshTokenRepository refreshTokenRepository;
    private final PasswordEncoder passwordEncoder;

    public AuthService(
            AuthProperties authProperties,
            PasetoService pasetoService,
            UserAccountRepository userAccountRepository,
            StoredRefreshTokenRepository refreshTokenRepository,
            PasswordEncoder passwordEncoder) {
        this.authProperties = authProperties;
        this.pasetoService = pasetoService;
        this.userAccountRepository = userAccountRepository;
        this.refreshTokenRepository = refreshTokenRepository;
        this.passwordEncoder = passwordEncoder;
    }

    @Transactional
    public LoginResponse login(String username, String password) {
        AppUser user =
                userAccountRepository
                        .findByUsername(username)
                        .orElseThrow(() -> new AuthenticationException("Invalid username or password"));
        if (!passwordEncoder.matches(password, user.getPasswordHash())) {
            log.warn("event=auth.login.failure reason=bad_credentials user={}", username);
            throw new AuthenticationException("Invalid username or password");
        }
        log.info("event=auth.login.success user={} role={}", username, user.getRole());
        return issueTokens(user.getUsername(), user.getRole());
    }

    @Transactional
    public LoginResponse refresh(String refreshToken) {
        Map<String, Object> claims = pasetoService.validateToken(refreshToken);
        Object typ = claims.get("typ");
        if (typ == null || !"refresh".equalsIgnoreCase(String.valueOf(typ))) {
            throw new AuthenticationException("Not a refresh token");
        }
        Object jtiObj = claims.get("jti");
        if (jtiObj == null || String.valueOf(jtiObj).isBlank()) {
            throw new AuthenticationException("Refresh token missing jti");
        }
        String jti = String.valueOf(jtiObj);
        Object sub = claims.get("sub");
        if (sub == null) {
            throw new AuthenticationException("Refresh token missing subject");
        }
        String subject = String.valueOf(sub);
        StoredRefreshToken stored =
                refreshTokenRepository
                        .findByJtiAndRevokedFalse(jti)
                        .orElseThrow(() -> new AuthenticationException("Refresh token revoked or unknown"));
        if (!stored.getUsername().equals(subject)) {
            throw new AuthenticationException("Refresh token subject mismatch");
        }
        stored.setRevoked(true);
        refreshTokenRepository.save(stored);
        String role = String.valueOf(claims.getOrDefault("role", "USER"));
        log.info("event=auth.refresh.success user={}", subject);
        return issueTokens(subject, role);
    }

    @Transactional
    public void logout(String refreshToken) {
        Map<String, Object> claims = pasetoService.validateToken(refreshToken);
        Object typ = claims.get("typ");
        if (typ == null || !"refresh".equalsIgnoreCase(String.valueOf(typ))) {
            throw new AuthenticationException("Not a refresh token");
        }
        Object jtiObj = claims.get("jti");
        if (jtiObj == null || String.valueOf(jtiObj).isBlank()) {
            return;
        }
        refreshTokenRepository
                .findByJtiAndRevokedFalse(String.valueOf(jtiObj))
                .ifPresent(
                        t -> {
                            t.setRevoked(true);
                            refreshTokenRepository.save(t);
                            log.info("event=auth.logout user={} jti={}", t.getUsername(), t.getJti());
                        });
    }

    private LoginResponse issueTokens(String subject, String role) {
        Instant now = Instant.now();
        Instant accessExpiry = now.plus(authProperties.getAccessTokenTtl());
        Map<String, Object> accessClaims = new LinkedHashMap<>();
        accessClaims.put("typ", "access");
        accessClaims.put("role", role);
        accessClaims.put("exp", accessExpiry.toString());

        Instant refreshExpiry = now.plus(authProperties.getRefreshTokenTtl());
        String jti = UUID.randomUUID().toString();
        Map<String, Object> refreshClaims = new LinkedHashMap<>();
        refreshClaims.put("typ", "refresh");
        refreshClaims.put("role", role);
        refreshClaims.put("jti", jti);
        refreshClaims.put("exp", refreshExpiry.toString());

        String access = pasetoService.generateToken(accessClaims, subject);
        String refresh = pasetoService.generateToken(refreshClaims, subject);
        refreshTokenRepository.save(new StoredRefreshToken(jti, subject, refreshExpiry));
        return new LoginResponse(access, refresh, authProperties.getAccessTokenTtl().toSeconds());
    }
}
