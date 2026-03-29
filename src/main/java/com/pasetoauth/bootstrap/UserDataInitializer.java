package com.pasetoauth.bootstrap;

import com.pasetoauth.persistence.AppUser;
import com.pasetoauth.persistence.UserAccountRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.core.annotation.Order;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;

@Component
@Order(0)
public class UserDataInitializer implements ApplicationRunner {

    private static final Logger log = LoggerFactory.getLogger(UserDataInitializer.class);

    private final UserAccountRepository users;
    private final PasswordEncoder passwordEncoder;

    public UserDataInitializer(UserAccountRepository users, PasswordEncoder passwordEncoder) {
        this.users = users;
        this.passwordEncoder = passwordEncoder;
    }

    @Override
    public void run(ApplicationArguments args) {
        if (users.count() > 0) {
            return;
        }
        users.save(new AppUser("demo", passwordEncoder.encode("demo"), "USER"));
        users.save(new AppUser("admin", passwordEncoder.encode("admin"), "ADMIN"));
        users.save(new AppUser("Sharmi", passwordEncoder.encode("Password"), "USER"));
        log.info(
                "Seeded default users: demo/demo (USER), admin/admin (ADMIN), Sharmi/Password (USER)");
    }
}
