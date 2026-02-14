package com.tutor.authservice.security.jwt;

import com.tutor.authservice.domain.User;
import com.tutor.authservice.dto.JwtAuthenticationDto;
import io.jsonwebtoken.*;
import io.jsonwebtoken.io.Decoders;
import io.jsonwebtoken.security.Keys;
import io.jsonwebtoken.security.SecurityException;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import javax.crypto.SecretKey;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.util.Date;
import java.util.HashMap;
import java.util.Map;

@Service
@Slf4j
public class JwtService {

    @Value("${jwt.secret}")
    private String SECRET;

    public JwtAuthenticationDto generateAuthToken(User user) {
        Map<String, Object> claims = new HashMap<>();

        claims.put("role", user.getRole().name());
        claims.put("userId", user.getId());

        JwtAuthenticationDto jwtDto = new JwtAuthenticationDto();
        jwtDto.setToken(generateAccessToken(claims, user.getEmail()));
        jwtDto.setRefreshToken(generateRefreshToken(claims, user.getEmail()));

        return jwtDto;
    }

    public JwtAuthenticationDto refreshBaseToken(User user, String refreshToken) {
        if (!validateJwtToken(refreshToken)) {
            log.error("Refresh token is invalid or expired");
            throw new RuntimeException("Invalid refresh token");
        }

        String emailFromToken = getEmailFromToken(refreshToken);
        if (!emailFromToken.equals(user.getEmail())) {
            throw new RuntimeException("Token owner mismatch");
        }

        Map<String, Object> claims = new HashMap<>();
        claims.put("role", user.getRole().name());
        claims.put("userId", user.getId());

        JwtAuthenticationDto jwtDto = new JwtAuthenticationDto();
        jwtDto.setToken(generateAccessToken(claims, user.getEmail()));
        jwtDto.setRefreshToken(refreshToken);

        return jwtDto;
    }

    public boolean validateJwtToken(String token) {
        try {
            Jwts.parser()
                    .verifyWith(getSigningKey())
                    .build()
                    .parseSignedClaims(token)
                    .getPayload();
            return true;
        } catch (ExpiredJwtException ex) {
            log.error("Expired JwtEx", ex);
        } catch (UnsupportedJwtException ex) {
            log.error("Unsupported JwtEx", ex);
        } catch (MalformedJwtException ex) {
            log.error("Malformed JwtEx", ex);
        } catch (SecurityException ex) {
            log.error("Security ex", ex);
        } catch (Exception ex) {
            log.error("invalid ex", ex);
        }
        return false;
    }

    public String getEmailFromToken(String token) {
        Claims claims = Jwts.parser()
                .verifyWith(getSigningKey())
                .build()
                .parseSignedClaims(token)
                .getPayload();
        return claims.getSubject();
    }

    private String generateAccessToken(Map<String, Object> claims, String email) {
        Date date = Date.from(LocalDateTime.now().plusMinutes(15).atZone(ZoneId.systemDefault()).toInstant());
        return Jwts.builder()
                .claims(claims)
                .subject(email)
                .expiration(date)
                .signWith(getSigningKey())
                .compact();
    }

    private String generateRefreshToken(Map<String, Object> claims, String email) {
        Date date = Date.from(LocalDateTime.now().plusDays(1).atZone(ZoneId.systemDefault()).toInstant());
        return Jwts.builder()
                .claims(claims)
                .subject(email)
                .expiration(date)
                .signWith(getSigningKey())
                .compact();
    }

    private SecretKey getSigningKey() {
        byte[] keyBytes = Decoders.BASE64.decode(SECRET);
        return Keys.hmacShaKeyFor(keyBytes);
    }


}
