package com.pasetoauth.paseto;

import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Configuration;

@Configuration
@EnableConfigurationProperties(PasetoProperties.class)
public class PasetoConfiguration {
}
