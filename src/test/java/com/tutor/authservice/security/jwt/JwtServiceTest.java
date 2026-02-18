package com.tutor.authservice.security.jwt;

import com.tutor.authservice.domain.Role;
import com.tutor.authservice.domain.User;
import com.tutor.authservice.dto.JwtAuthenticationDto;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.Base64;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

@ExtendWith(MockitoExtension.class)
class JwtServiceTest {

    @InjectMocks
    private JwtService jwtService;

    private User testUser;
    private final String secret = Base64.getEncoder().encodeToString("my-256-bit-secret-key-for-testing-purposes-only".getBytes());

    @BeforeEach
    void setUp() throws Exception {
        ReflectionTestUtils.setField(jwtService, "SECRET", secret);

        testUser = new User();
        setField(testUser, "id", UUID.randomUUID());
        setField(testUser, "email", "test@example.com");
        setField(testUser, "password", "password");
        setField(testUser, "role", Role.ROLE_CLIENT);
    }

    private void setField(Object target, String fieldName, Object value) throws Exception {
        java.lang.reflect.Field field = target.getClass().getDeclaredField(fieldName);
        field.setAccessible(true);
        field.set(target, value);
    }

    private String getToken(JwtAuthenticationDto dto) throws Exception {
        java.lang.reflect.Field field = JwtAuthenticationDto.class.getDeclaredField("token");
        field.setAccessible(true);
        return (String) field.get(dto);
    }

    private String getRefreshToken(JwtAuthenticationDto dto) throws Exception {
        java.lang.reflect.Field field = JwtAuthenticationDto.class.getDeclaredField("refreshToken");
        field.setAccessible(true);
        return (String) field.get(dto);
    }

    @Test
    void generateAuthToken_ShouldReturnTokens() throws Exception {
        // When
        JwtAuthenticationDto result = jwtService.generateAuthToken(testUser);

        // Then
        assertNotNull(result);
        assertNotNull(getToken(result));
        assertNotNull(getRefreshToken(result));
        assertNotEquals(getToken(result), getRefreshToken(result));
    }

    @Test
    void validateJwtToken_ShouldReturnTrue_ForValidToken() throws Exception {
        // Given
        JwtAuthenticationDto tokens = jwtService.generateAuthToken(testUser);

        // When
        boolean isValid = jwtService.validateJwtToken(getToken(tokens));

        // Then
        assertTrue(isValid);
    }

    @Test
    void validateJwtToken_ShouldReturnFalse_ForInvalidToken() {
        // When
        boolean isValid = jwtService.validateJwtToken("invalid.token.here");

        // Then
        assertFalse(isValid);
    }

    @Test
    void getEmailFromToken_ShouldReturnEmail() throws Exception {
        // Given
        JwtAuthenticationDto tokens = jwtService.generateAuthToken(testUser);

        // When
        String email = jwtService.getEmailFromToken(getToken(tokens));

        // Then
        assertEquals("test@example.com", email);
    }

    @Test
    void refreshBaseToken_ShouldReturnNewAccessToken() throws Exception {
        // Given
        JwtAuthenticationDto tokens = jwtService.generateAuthToken(testUser);

        // When
        JwtAuthenticationDto result = jwtService.refreshBaseToken(testUser, getRefreshToken(tokens));

        // Then
        assertNotNull(result);
        assertNotNull(getToken(result));
        assertEquals(getRefreshToken(tokens), getRefreshToken(result));
    }

    @Test
    void refreshBaseToken_ShouldThrowException_WhenTokenInvalid() {
        // When & Then
        assertThrows(RuntimeException.class, () ->
                jwtService.refreshBaseToken(testUser, "invalid.token"));
    }

    @Test
    void refreshBaseToken_ShouldThrowException_WhenEmailMismatch() throws Exception {
        // Given
        JwtAuthenticationDto tokens = jwtService.generateAuthToken(testUser);
        User differentUser = new User();
        setField(differentUser, "id", UUID.randomUUID());
        setField(differentUser, "email", "different@example.com");
        setField(differentUser, "role", Role.ROLE_TUTOR);

        // When & Then
        assertThrows(RuntimeException.class, () ->
                jwtService.refreshBaseToken(differentUser, getRefreshToken(tokens)));
    }
}