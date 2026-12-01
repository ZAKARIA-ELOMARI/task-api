package ma.enset.taskapi.service;

import ma.enset.taskapi.dto.SignupRequest;
import ma.enset.taskapi.dto.UserResponse;
import ma.enset.taskapi.exception.EmailAlreadyRegisteredException;
import ma.enset.taskapi.model.User;
import ma.enset.taskapi.model.UserRole;
import ma.enset.taskapi.repository.UserRepository;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.Locale;

@Service
@Transactional
public class AuthService {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;

    public AuthService(UserRepository userRepository, PasswordEncoder passwordEncoder) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
    }

    public UserResponse signup(SignupRequest request) {
        String email = request.email().trim().toLowerCase(Locale.ROOT);
        if (userRepository.existsByEmailIgnoreCase(email)) {
            throw new EmailAlreadyRegisteredException();
        }
        User user = new User(email, passwordEncoder.encode(request.password()), UserRole.TECHNICIAN);
        return UserResponse.from(userRepository.save(user));
    }
}
