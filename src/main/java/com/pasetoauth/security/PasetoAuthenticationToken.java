package com.pasetoauth.security;

import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;

public class PasetoAuthenticationToken extends AbstractAuthenticationToken {

    private final String subject;
    private final Map<String, Object> claims;

    public PasetoAuthenticationToken(Map<String, Object> claims) {
        super(extractRoles(claims));
        Object sub = claims.get("sub");
        this.subject = sub != null ? String.valueOf(sub) : "";
        this.claims = Map.copyOf(claims);
        setAuthenticated(true);
    }

    private static Collection<GrantedAuthority> extractRoles(Map<String, Object> claims) {
        Object role = claims.get("role");
        if (role == null || String.valueOf(role).isBlank()) {
            return List.of();
        }
        String raw = String.valueOf(role).trim();
        return Stream.of(raw.split(","))
                .map(String::trim)
                .filter(s -> !s.isEmpty())
                .map(r -> r.toUpperCase().startsWith("ROLE_") ? r : "ROLE_" + r.toUpperCase())
                .map(SimpleGrantedAuthority::new)
                .collect(Collectors.toList());
    }

    @Override
    public Object getCredentials() {
        return null;
    }

    @Override
    public Object getPrincipal() {
        return subject;
    }

    public Map<String, Object> getClaims() {
        return claims;
    }
}
