package com.tutor.authservice.controller;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.tutor.authservice.domain.Role;
import com.tutor.authservice.dto.JwtAuthenticationDto;
import com.tutor.authservice.dto.RefreshTokenDto;
import com.tutor.authservice.dto.RegisterRequestDto;
import com.tutor.authservice.dto.UserCredentialsDto;
import com.tutor.authservice.exception.EmailAlreadyExistsException;
import com.tutor.authservice.exceptionHandler.GlobalExceptionHandler;
import com.tutor.authservice.service.UserService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.http.MediaType;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@ExtendWith(MockitoExtension.class)
class AuthControllerTest {

    private MockMvc mockMvc;

    @Mock
    private UserService userService;

    @InjectMocks
    private AuthController authController;

    private ObjectMapper objectMapper;

    @BeforeEach
    void setUp() {
        mockMvc = MockMvcBuilders.standaloneSetup(authController)
                .setControllerAdvice(new GlobalExceptionHandler())
                .build();
        objectMapper = new ObjectMapper();
    }

    @Test
    void register_ShouldReturnCreated() throws Exception {
        // Given
        RegisterRequestDto requestDto = new RegisterRequestDto();
        setField(requestDto, "email", "test@example.com");
        setField(requestDto, "password", "password123");
        setField(requestDto, "role", Role.ROLE_CLIENT);

        JwtAuthenticationDto responseDto = new JwtAuthenticationDto();
        setField(responseDto, "token", "accessToken");
        setField(responseDto, "refreshToken", "refreshToken");

        when(userService.register(any(RegisterRequestDto.class))).thenReturn(responseDto);

        // When & Then
        mockMvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(requestDto)))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.token").value("accessToken"))
                .andExpect(jsonPath("$.refreshToken").value("refreshToken"));
    }

    @Test
    void register_ShouldReturnConflict_WhenEmailExists() throws Exception {
        // Given
        RegisterRequestDto requestDto = new RegisterRequestDto();
        setField(requestDto, "email", "test@example.com");
        setField(requestDto, "password", "password123");
        setField(requestDto, "role", Role.ROLE_CLIENT);

        when(userService.register(any(RegisterRequestDto.class)))
                .thenThrow(new EmailAlreadyExistsException("test@example.com"));

        // When & Then
        mockMvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(requestDto)))
                .andExpect(status().isConflict());
    }

    @Test
    void login_ShouldReturnOk() throws Exception {
        // Given
        UserCredentialsDto requestDto = new UserCredentialsDto();
        setField(requestDto, "email", "test@example.com");
        setField(requestDto, "password", "password123");

        JwtAuthenticationDto responseDto = new JwtAuthenticationDto();
        setField(responseDto, "token", "accessToken");
        setField(responseDto, "refreshToken", "refreshToken");

        when(userService.login(any(UserCredentialsDto.class))).thenReturn(responseDto);

        // When & Then
        mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(requestDto)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.token").value("accessToken"))
                .andExpect(jsonPath("$.refreshToken").value("refreshToken"));
    }

    @Test
    void login_ShouldReturnUnauthorized_WhenBadCredentials() throws Exception {
        // Given
        UserCredentialsDto requestDto = new UserCredentialsDto();
        setField(requestDto, "email", "test@example.com");
        setField(requestDto, "password", "wrongpassword");

        when(userService.login(any(UserCredentialsDto.class)))
                .thenThrow(new BadCredentialsException("Invalid email or password"));

        // When & Then
        mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(requestDto)))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void refresh_ShouldReturnOk() throws Exception {
        // Given
        RefreshTokenDto requestDto = new RefreshTokenDto();
        setField(requestDto, "refreshToken", "validRefreshToken");

        JwtAuthenticationDto responseDto = new JwtAuthenticationDto();
        setField(responseDto, "token", "newAccessToken");
        setField(responseDto, "refreshToken", "validRefreshToken");

        when(userService.refreshToken(any(RefreshTokenDto.class))).thenReturn(responseDto);

        // When & Then
        mockMvc.perform(post("/api/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(requestDto)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.token").value("newAccessToken"))
                .andExpect(jsonPath("$.refreshToken").value("validRefreshToken"));
    }

    @Test
    void refresh_ShouldReturnUnauthorized_WhenInvalidToken() throws Exception {
        // Given
        RefreshTokenDto requestDto = new RefreshTokenDto();
        setField(requestDto, "refreshToken", "invalidToken");

        when(userService.refreshToken(any(RefreshTokenDto.class)))
                .thenThrow(new BadCredentialsException("Invalid refresh token"));

        // When & Then
        mockMvc.perform(post("/api/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(requestDto)))
                .andExpect(status().isUnauthorized());
    }

    private void setField(Object target, String fieldName, Object value) throws Exception {
        java.lang.reflect.Field field = target.getClass().getDeclaredField(fieldName);
        field.setAccessible(true);
        field.set(target, value);
    }
}