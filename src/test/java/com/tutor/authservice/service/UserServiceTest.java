package com.tutor.authservice.service;

import com.tutor.authservice.domain.Role;
import com.tutor.authservice.domain.User;
import com.tutor.authservice.dto.JwtAuthenticationDto;
import com.tutor.authservice.dto.RefreshTokenDto;
import com.tutor.authservice.dto.RegisterRequestDto;
import com.tutor.authservice.dto.UserCredentialsDto;
import com.tutor.authservice.exception.EmailAlreadyExistsException;
import com.tutor.authservice.repository.UserRepository;
import com.tutor.authservice.security.jwt.JwtService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.util.Optional;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class UserServiceTest {

    @Mock
    private UserRepository userRepository;

    @Mock
    private PasswordEncoder passwordEncoder;

    @Mock
    private JwtService jwtService;

    @Mock
    private AuthenticationManager authenticationManager;

    @InjectMocks
    private UserService userService;

    private User testUser;
    private RegisterRequestDto registerRequestDto;
    private UserCredentialsDto userCredentialsDto;
    private JwtAuthenticationDto jwtAuthenticationDto;

    @BeforeEach
    void setUp() {
        testUser = new User();
        testUser.setId(UUID.randomUUID());
        testUser.setEmail("test@example.com");
        testUser.setPassword("encodedPassword");
        testUser.setRole(Role.ROLE_CLIENT);

        registerRequestDto = new RegisterRequestDto();
        registerRequestDto.setEmail("test@example.com");
        registerRequestDto.setPassword("password123");
        registerRequestDto.setRole(Role.ROLE_CLIENT);

        userCredentialsDto = new UserCredentialsDto();
        userCredentialsDto.setEmail("test@example.com");
        userCredentialsDto.setPassword("password123");

        jwtAuthenticationDto = new JwtAuthenticationDto();
        jwtAuthenticationDto.setToken("accessToken");
        jwtAuthenticationDto.setRefreshToken("refreshToken");
    }

    @Test
    void register_ShouldCreateNewUser() {
        // Given
        when(userRepository.existsByEmail(registerRequestDto.getEmail())).thenReturn(false);
        when(passwordEncoder.encode(registerRequestDto.getPassword())).thenReturn("encodedPassword");
        when(userRepository.save(any(User.class))).thenReturn(testUser);
        when(jwtService.generateAuthToken(any(User.class))).thenReturn(jwtAuthenticationDto);

        // When
        JwtAuthenticationDto result = userService.register(registerRequestDto);

        // Then
        assertNotNull(result);
        assertEquals("accessToken", result.getToken());
        assertEquals("refreshToken", result.getRefreshToken());
        verify(userRepository).existsByEmail(registerRequestDto.getEmail());
        verify(userRepository).save(any(User.class));
        verify(jwtService).generateAuthToken(any(User.class));
    }

    @Test
    void register_ShouldThrowEmailAlreadyExistsException() {
        // Given
        when(userRepository.existsByEmail(registerRequestDto.getEmail())).thenReturn(true);

        // When & Then
        assertThrows(EmailAlreadyExistsException.class, () -> userService.register(registerRequestDto));
        verify(userRepository).existsByEmail(registerRequestDto.getEmail());
        verify(userRepository, never()).save(any(User.class));
    }

    @Test
    void login_ShouldReturnTokens() {
        // Given
        Authentication authentication = mock(Authentication.class);
        when(authentication.getPrincipal()).thenReturn(testUser);
        when(authenticationManager.authenticate(any(UsernamePasswordAuthenticationToken.class)))
                .thenReturn(authentication);
        when(jwtService.generateAuthToken(testUser)).thenReturn(jwtAuthenticationDto);

        // When
        JwtAuthenticationDto result = userService.login(userCredentialsDto);

        // Then
        assertNotNull(result);
        assertEquals("accessToken", result.getToken());
        assertEquals("refreshToken", result.getRefreshToken());
        verify(authenticationManager).authenticate(any(UsernamePasswordAuthenticationToken.class));
        verify(jwtService).generateAuthToken(testUser);
    }

    @Test
    void login_ShouldThrowBadCredentialsException() {
        // Given
        when(authenticationManager.authenticate(any(UsernamePasswordAuthenticationToken.class)))
                .thenThrow(new BadCredentialsException("Bad credentials"));

        // When & Then
        assertThrows(BadCredentialsException.class, () -> userService.login(userCredentialsDto));
        verify(authenticationManager).authenticate(any(UsernamePasswordAuthenticationToken.class));
    }

    @Test
    void refreshToken_ShouldReturnNewTokens() {
        // Given
        RefreshTokenDto refreshTokenDto = new RefreshTokenDto();
        refreshTokenDto.setRefreshToken("validRefreshToken");

        when(jwtService.validateJwtToken("validRefreshToken")).thenReturn(true);
        when(jwtService.getEmailFromToken("validRefreshToken")).thenReturn("test@example.com");
        when(userRepository.findByEmail("test@example.com")).thenReturn(Optional.of(testUser));
        when(jwtService.refreshBaseToken(testUser, "validRefreshToken")).thenReturn(jwtAuthenticationDto);

        // When
        JwtAuthenticationDto result = userService.refreshToken(refreshTokenDto);

        // Then
        assertNotNull(result);
        assertEquals("accessToken", result.getToken());
        verify(jwtService).validateJwtToken("validRefreshToken");
        verify(jwtService).getEmailFromToken("validRefreshToken");
        verify(userRepository).findByEmail("test@example.com");
        verify(jwtService).refreshBaseToken(testUser, "validRefreshToken");
    }

    @Test
    void refreshToken_ShouldThrowBadCredentialsException_WhenTokenInvalid() {
        // Given
        RefreshTokenDto refreshTokenDto = new RefreshTokenDto();
        refreshTokenDto.setRefreshToken("invalidToken");

        when(jwtService.validateJwtToken("invalidToken")).thenReturn(false);

        // When & Then
        assertThrows(BadCredentialsException.class, () -> userService.refreshToken(refreshTokenDto));
        verify(jwtService).validateJwtToken("invalidToken");
        verify(userRepository, never()).findByEmail(any());
    }

    @Test
    void refreshToken_ShouldThrowBadCredentialsException_WhenUserNotFound() {
        // Given
        RefreshTokenDto refreshTokenDto = new RefreshTokenDto();
        refreshTokenDto.setRefreshToken("validRefreshToken");

        when(jwtService.validateJwtToken("validRefreshToken")).thenReturn(true);
        when(jwtService.getEmailFromToken("validRefreshToken")).thenReturn("nonexistent@example.com");
        when(userRepository.findByEmail("nonexistent@example.com")).thenReturn(Optional.empty());

        // When & Then
        assertThrows(BadCredentialsException.class, () -> userService.refreshToken(refreshTokenDto));
        verify(userRepository).findByEmail("nonexistent@example.com");
    }
}