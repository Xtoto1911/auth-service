package com.tutor.authservice.service;

import com.tutor.authservice.domain.User;
import com.tutor.authservice.dto.JwtAuthenticationDto;
import com.tutor.authservice.dto.RefreshTokenDto;
import com.tutor.authservice.dto.RegisterRequestDto;
import com.tutor.authservice.dto.UserCredentialsDto;
import com.tutor.authservice.exception.EmailAlreadyExistsException;
import com.tutor.authservice.repository.UserRepository;
import com.tutor.authservice.security.jwt.JwtService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.web.embedded.undertow.UndertowServletWebServerFactory;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

@Service
@RequiredArgsConstructor
@Slf4j
public class UserService {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final JwtService jwtService;
    private final AuthenticationManager authenticationManager;


    public JwtAuthenticationDto register(RegisterRequestDto dto) {
        if (userRepository.existsByEmail(dto.getEmail())) {
            throw new EmailAlreadyExistsException(dto.getEmail());
        }

        User user = new User();
        user.setEmail(dto.getEmail());
        user.setPassword(passwordEncoder.encode(dto.getPassword()));
        user.setRole(dto.getRole());

        userRepository.save(user);
        log.info("User registered : {}", dto.getEmail());

        return jwtService.generateAuthToken(user);
    }

    public JwtAuthenticationDto login(UserCredentialsDto dto) {
        try {
            Authentication authentication = authenticationManager.authenticate(
                    new UsernamePasswordAuthenticationToken(dto.getEmail(), dto.getPassword())
            );

            User user = (User) authentication.getPrincipal();
            JwtAuthenticationDto tokens = jwtService.generateAuthToken(user);

            log.info("User logged in: {}", dto.getEmail());

            return tokens;
        } catch (BadCredentialsException e) {
            throw new BadCredentialsException("Invalid email or password");
        }
    }

    public JwtAuthenticationDto refreshToken(RefreshTokenDto dto) {
        if (!jwtService.validateJwtToken(dto.getRefreshToken())) {
            throw new BadCredentialsException("Invalid refresh token");
        }

        String email = jwtService.getEmailFromToken(dto.getRefreshToken());
        User user = userRepository.findByEmail(email)
                .orElseThrow(() -> new BadCredentialsException("User not found"));

        return jwtService.refreshBaseToken(user, dto.getRefreshToken());
    }
}
