package com.pasetoauth.persistence;

import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;

public interface UserAccountRepository extends JpaRepository<AppUser, Long> {

    Optional<AppUser> findByUsername(String username);
}
