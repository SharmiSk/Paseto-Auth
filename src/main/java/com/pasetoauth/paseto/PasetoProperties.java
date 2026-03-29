package com.pasetoauth.paseto;

import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties(prefix = "paseto.local")
public class PasetoProperties {

    /**
     * Base64 (standard or URL-safe without padding) encoding of exactly 32 bytes.
     */
    private String secretKey = "";

    public String getSecretKey() {
        return secretKey;
    }

    public void setSecretKey(String secretKey) {
        this.secretKey = secretKey;
    }
}
