package uz.broker.secur2.auth;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import uz.broker.secur2.config.JwtService;
import uz.broker.secur2.user.User;
import uz.broker.secur2.user.UserRepo;

import java.util.HashMap;
import java.util.Map;

@Service
public class AuthService {

    @Autowired
    private AuthenticationManager authenticationManager;
    @Autowired
    private UserRepo userRepo;
    @Autowired
    private JwtService jwtService;

    private final PasswordEncoder passwordEncoder;

    public AuthService(PasswordEncoder passwordEncoder) {
        this.passwordEncoder = passwordEncoder;
    }

    public AuthResponse register(User request) {
        var user = new User();
        user.setName(request.getName());
        user.setUsername(request.getUsername());
        user.setPassword(passwordEncoder.encode(request.getPassword()));
        user.setRole(request.getRole());
        userRepo.save(user);
        String token = jwtService.generateToken(user, generateExtractClaims(user));
        return new AuthResponse(token);
    }

    private AuthResponse login(AuthRequest req) {

        UsernamePasswordAuthenticationToken authenticationToken = new UsernamePasswordAuthenticationToken(
                req.getUsername(),
                req.getPassword()
        );
        authenticationManager.authenticate(authenticationToken);

        User user = userRepo.findByUsername(req.getUsername()).get();

        String jwt = jwtService.generateToken(user, generateExtractClaims(user));

        return new AuthResponse(jwt);
    }

    private Map<String, Object> generateExtractClaims(User user) {
        Map<String, Object> claims = new HashMap<>();
        claims.put("name", user.getName());
        claims.put("role", user.getRole().name());
        return claims;
    }

}
