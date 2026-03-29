package com.pasetoauth.api.dto;

/**
 * Optional JSON body for {@code POST /api/paseto/validate}. You may send the token here or use a Bearer token in the
 * {@code Authorization} header instead.
 */
public record ValidateTokenRequest(String token) {}
