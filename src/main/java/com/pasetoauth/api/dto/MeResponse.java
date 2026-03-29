package com.pasetoauth.api.dto;

import java.util.Map;

public record MeResponse(String subject, Map<String, Object> claims) {}
