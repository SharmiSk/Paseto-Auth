package com.pasetoauth.api;

import com.pasetoauth.api.dto.ClaimsResponse;
import com.pasetoauth.api.dto.GenerateTokenRequest;
import com.pasetoauth.api.dto.TokenResponse;
import com.pasetoauth.api.dto.ValidateTokenRequest;
import com.pasetoauth.paseto.PasetoService;
import jakarta.validation.Valid;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

@RestController
@RequestMapping("/api/paseto")
public class PasetoTokenController {

    private final PasetoService pasetoService;

    public PasetoTokenController(PasetoService pasetoService) {
        this.pasetoService = pasetoService;
    }

    /**
     * Dev / debugging: mint a token with arbitrary claims. Prefer {@code POST /api/auth/login} for a realistic flow
     * (access + refresh, roles, TTLs). Disable or protect this in production.
     */
    @PostMapping("/token")
    @ResponseStatus(HttpStatus.CREATED)
    public TokenResponse generateToken(@Valid @RequestBody GenerateTokenRequest request) {
        String token = pasetoService.generateToken(request.claims(), request.subject());
        return new TokenResponse(token);
    }

    /**
     * Token may be sent as JSON {@code {"token":"v4.local..."}} or as {@code Authorization: Bearer v4.local...}
     * (Postman “Bearer Token” tab).
     */
    @PostMapping("/validate")
    public ClaimsResponse validateToken(
            @RequestBody(required = false) ValidateTokenRequest body,
            @RequestHeader(value = HttpHeaders.AUTHORIZATION, required = false) String authorization) {
        String token = resolvePasetoToken(body, authorization);
        if (token == null || token.isBlank()) {
            throw new ResponseStatusException(
                    HttpStatus.BAD_REQUEST,
                    "Send the PASETO string in the JSON body as {\"token\":\"v4.local...\"} "
                            + "or in the Authorization header as Bearer <token>.");
        }
        return new ClaimsResponse(pasetoService.validateToken(token));
    }

    private static String resolvePasetoToken(ValidateTokenRequest body, String authorization) {
        if (body != null && body.token() != null && !body.token().isBlank()) {
            return body.token().strip();
        }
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
