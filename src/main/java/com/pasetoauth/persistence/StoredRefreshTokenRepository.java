package com.pasetoauth.persistence;

import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;

public interface StoredRefreshTokenRepository extends JpaRepository<StoredRefreshToken, Long> {

    Optional<StoredRefreshToken> findByJtiAndRevokedFalse(String jti);
}
