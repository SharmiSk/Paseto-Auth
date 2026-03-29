package com.pasetoauth.api.dto;

public record LoginResponse(String accessToken, String refreshToken, long expiresInSeconds) {}
