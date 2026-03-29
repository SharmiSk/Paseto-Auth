package com.pasetoauth.security;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.pasetoauth.api.dto.ErrorResponse;
import com.pasetoauth.paseto.AuthenticationException;
import com.pasetoauth.paseto.PasetoService;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.Map;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;
import org.springframework.util.AntPathMatcher;
import org.springframework.web.filter.OncePerRequestFilter;

@Component
public class PasetoAuthenticationFilter extends OncePerRequestFilter {

    private static final Logger log = LoggerFactory.getLogger(PasetoAuthenticationFilter.class);

    private final PasetoService pasetoService;
    private final ObjectMapper objectMapper;
    private final AntPathMatcher pathMatcher = new AntPathMatcher();

    /** Paths where we do not parse Bearer tokens (login, refresh, paseto playground). */
    private static final String[] SKIP = {"/api/auth/**", "/api/paseto/**"};

    public PasetoAuthenticationFilter(PasetoService pasetoService, ObjectMapper objectMapper) {
        this.pasetoService = pasetoService;
        this.objectMapper = objectMapper;
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        String uri = request.getRequestURI();
        for (String pattern : SKIP) {
            if (pathMatcher.match(pattern, uri)) {
                return true;
            }
        }
        return false;
    }

    @Override
    protected void doFilterInternal(
            HttpServletRequest request, HttpServletResponse response, FilterChain filterChain)
            throws ServletException, IOException {
        String header = request.getHeader(HttpHeaders.AUTHORIZATION);
        String bearer = resolveBearer(header);
        if (bearer == null || bearer.isBlank()) {
            filterChain.doFilter(request, response);
            return;
        }
        try {
            Map<String, Object> claims = pasetoService.validateToken(bearer);
            if (!isAccessToken(claims)) {
                writeUnauthorized(response, "AUTH_TOKEN_TYPE", "Use an access token (not a refresh token)");
                return;
            }
            PasetoAuthenticationToken authentication = new PasetoAuthenticationToken(claims);
            SecurityContextHolder.getContext().setAuthentication(authentication);
        } catch (AuthenticationException ex) {
            SecurityContextHolder.clearContext();
            log.warn(
                    "event=auth.bearer.invalid path={} message={}",
                    request.getRequestURI(),
                    ex.getMessage());
            writeUnauthorized(response, "AUTH_TOKEN_INVALID", ex.getMessage());
            return;
        }
        filterChain.doFilter(request, response);
    }

    private static boolean isAccessToken(Map<String, Object> claims) {
        Object typ = claims.get("typ");
        if (typ == null) {
            return true;
        }
        return "access".equalsIgnoreCase(String.valueOf(typ));
    }

    private void writeUnauthorized(HttpServletResponse response, String code, String message) throws IOException {
        response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        objectMapper.writeValue(response.getWriter(), new ErrorResponse(code, message));
    }

    private static String resolveBearer(String authorization) {
        if (authorization == null || authorization.isBlank()) {
            return null;
        }
        String v = authorization.strip();
        if (v.length() > 7 && v.regionMatches(true, 0, "Bearer ", 0, 7)) {
            return v.substring(7).strip();
        }
        return null;
    }
}
