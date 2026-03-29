package com.pasetoauth.api.dto;

import jakarta.validation.constraints.NotBlank;
import java.util.Map;

public record GenerateTokenRequest(
        @NotBlank String subject,
        Map<String, Object> claims) {

    public GenerateTokenRequest {
        if (claims == null) {
            claims = Map.of();
        }
    }
}
