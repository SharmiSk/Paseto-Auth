package com.pasetoauth.api;

import com.pasetoauth.api.dto.MeResponse;
import com.pasetoauth.security.PasetoAuthenticationToken;
import java.util.Map;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class MeController {

    @GetMapping("/api/me")
    @PreAuthorize("hasAnyRole('USER','ADMIN')")
    public MeResponse me(Authentication authentication) {
        if (authentication instanceof PasetoAuthenticationToken) {
            PasetoAuthenticationToken token = (PasetoAuthenticationToken) authentication;
            return new MeResponse(authentication.getName(), token.getClaims());
        }
        return new MeResponse(
                authentication != null ? authentication.getName() : "", Map.of());
    }
}
