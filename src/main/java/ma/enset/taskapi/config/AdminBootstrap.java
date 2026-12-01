package ma.enset.taskapi.config;

import ma.enset.taskapi.model.User;
import ma.enset.taskapi.model.UserRole;
import ma.enset.taskapi.repository.UserRepository;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;

import java.util.Locale;

@Component
public class AdminBootstrap implements ApplicationRunner {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final String email;
    private final String password;

    public AdminBootstrap(
            UserRepository userRepository,
            PasswordEncoder passwordEncoder,
            @Value("${APP_ADMIN_EMAIL:}") String email,
            @Value("${APP_ADMIN_PASSWORD:}") String password) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.email = email;
        this.password = password;
    }

    @Override
    public void run(ApplicationArguments args) {
        if (email.isBlank() && password.isBlank()) {
            return;
        }
        if (email.isBlank() || password.isBlank() || password.length() < 12) {
            throw new IllegalStateException("APP_ADMIN_EMAIL et un APP_ADMIN_PASSWORD d'au moins 12 caractères sont requis ensemble");
        }
        String normalizedEmail = email.trim().toLowerCase(Locale.ROOT);
        userRepository.findByEmailIgnoreCase(normalizedEmail).ifPresentOrElse(
                existing -> {
                    if (existing.getRole() != UserRole.ADMIN) {
                        throw new IllegalStateException("L'adresse APP_ADMIN_EMAIL est déjà associée à un compte technicien");
                    }
                },
                () -> userRepository.save(new User(
                        normalizedEmail,
                        passwordEncoder.encode(password),
                        UserRole.ADMIN)));
    }
}
