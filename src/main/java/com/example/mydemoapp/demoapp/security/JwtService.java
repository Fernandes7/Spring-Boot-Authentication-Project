package com.example.mydemoapp.demoapp.security;

import java.nio.charset.StandardCharsets;
import java.util.Date;
import java.util.UUID;

import javax.crypto.SecretKey;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;

import org.springframework.stereotype.Service;

import com.example.mydemoapp.demoapp.config.SecurityProperties;
import com.example.mydemoapp.demoapp.user.Role;
import com.example.mydemoapp.demoapp.user.User;

@Service
public class JwtService {

	private final SecurityProperties securityProperties;
	private final SecretKey secretKey;

	public JwtService(SecurityProperties securityProperties) {
		this.securityProperties = securityProperties;
		byte[] keyBytes = securityProperties.getJwt().getSecret().getBytes(StandardCharsets.UTF_8);
		if (keyBytes.length < 32) {
			throw new IllegalStateException(
					"app.security.jwt.secret must be at least 32 bytes (use a long random string / env JWT_SECRET)");
		}
		this.secretKey = Keys.hmacShaKeyFor(keyBytes);
	}

	public String generateAccessToken(User user) {
		long now = System.currentTimeMillis();
		long expiry = now + securityProperties.getJwt().getAccessTokenExpirationMs();

		return Jwts.builder()
				.id(UUID.randomUUID().toString())
				.issuer(securityProperties.getJwt().getIssuer())
				.subject(user.getId().toString())
				.claim("email", user.getEmail())
				.claim("role", user.getRole().name())
				.issuedAt(new Date(now))
				.expiration(new Date(expiry))
				.signWith(secretKey)
				.compact();
	}

	public AccessTokenClaims parseAccessToken(String token) {
		try {
			Claims claims = Jwts.parser()
					.verifyWith(secretKey)
					.requireIssuer(securityProperties.getJwt().getIssuer())
					.build()
					.parseSignedClaims(token)
					.getPayload();

			UUID userId = UUID.fromString(claims.getSubject());
			String email = claims.get("email", String.class);
			Role role = Role.valueOf(claims.get("role", String.class));
			return new AccessTokenClaims(userId, email, role);
		}
		catch (JwtException | IllegalArgumentException ex) {
			throw new InvalidTokenException("Invalid or expired access token");
		}
	}

	public record AccessTokenClaims(UUID userId, String email, Role role) {
	}
}
