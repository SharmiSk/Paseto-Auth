package com.pasetoauth.api.dto;

public record ErrorResponse(String code, String message) {

    public ErrorResponse(String message) {
        this(null, message);
    }
}
