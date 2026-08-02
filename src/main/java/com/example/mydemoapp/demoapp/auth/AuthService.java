package com.example.mydemoapp.demoapp.auth;

import java.time.Instant;
import java.util.UUID;

import org.springframework.http.HttpStatus;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import com.example.mydemoapp.demoapp.auth.dto.AuthResponse;
import com.example.mydemoapp.demoapp.auth.dto.LoginRequest;
import com.example.mydemoapp.demoapp.auth.dto.RegisterRequest;
import com.example.mydemoapp.demoapp.common.ApiException;
import com.example.mydemoapp.demoapp.config.SecurityProperties;
import com.example.mydemoapp.demoapp.security.JwtService;
import com.example.mydemoapp.demoapp.security.TokenHasher;
import com.example.mydemoapp.demoapp.user.Role;
import com.example.mydemoapp.demoapp.user.User;
import com.example.mydemoapp.demoapp.user.UserRepository;

@Service
public class AuthService {

	private static final String GENERIC_AUTH_ERROR = "Invalid email or password";

	private final UserRepository userRepository;
	private final RefreshTokenRepository refreshTokenRepository;
	private final PasswordEncoder passwordEncoder;
	private final JwtService jwtService;
	private final TokenHasher tokenHasher;
	private final SecurityProperties securityProperties;

	public AuthService(
			UserRepository userRepository,
			RefreshTokenRepository refreshTokenRepository,
			PasswordEncoder passwordEncoder,
			JwtService jwtService,
			TokenHasher tokenHasher,
			SecurityProperties securityProperties) {
		this.userRepository = userRepository;
		this.refreshTokenRepository = refreshTokenRepository;
		this.passwordEncoder = passwordEncoder;
		this.jwtService = jwtService;
		this.tokenHasher = tokenHasher;
		this.securityProperties = securityProperties;
	}

	@Transactional
	public AuthResponse register(RegisterRequest request) {
		String email = request.email().trim().toLowerCase();

		if (userRepository.existsByEmailIgnoreCase(email)) {
			// Same generic style as login where possible — still 409 for clear client UX on signup
			throw new ApiException(HttpStatus.CONFLICT.value(), "Conflict", "Email is already registered");
		}

		User user = new User(
				email,
				passwordEncoder.encode(request.password()),
				request.fullName(),
				Role.USER);

		userRepository.save(user);
		return issueTokens(user, UUID.randomUUID());
	}

	@Transactional
	public AuthResponse login(LoginRequest request) {
		String email = request.email().trim().toLowerCase();

		User user = userRepository.findByEmailIgnoreCase(email)
				.orElseThrow(() -> new ApiException(HttpStatus.UNAUTHORIZED.value(), "Unauthorized", GENERIC_AUTH_ERROR));

		if (!user.isEnabled()) {
			throw new ApiException(HttpStatus.UNAUTHORIZED.value(), "Unauthorized", "Account is disabled");
		}

		if (user.isCurrentlyLocked()) {
			throw new ApiException(HttpStatus.UNAUTHORIZED.value(), "Unauthorized",
					"Account is temporarily locked due to failed login attempts");
		}

		if (!passwordEncoder.matches(request.password(), user.getPassword())) {
			user.registerFailedLogin(
					securityProperties.getMaxFailedAttempts(),
					securityProperties.getLockDurationMinutes());
			userRepository.save(user);
			throw new ApiException(HttpStatus.UNAUTHORIZED.value(), "Unauthorized", GENERIC_AUTH_ERROR);
		}

		user.registerSuccessfulLogin();
		userRepository.save(user);

		return issueTokens(user, UUID.randomUUID());
	}

	/**
	 * Refresh token rotation with reuse detection.
	 * If a revoked token from a family is presented again, the whole family is revoked
	 * (typical stolen-token attack pattern).
	 */
	@Transactional
	public AuthResponse refresh(String rawRefreshToken) {
		String hash = tokenHasher.sha256(rawRefreshToken);

		RefreshToken stored = refreshTokenRepository.findByTokenHash(hash)
				.orElseThrow(() -> new ApiException(HttpStatus.UNAUTHORIZED.value(), "Unauthorized",
						"Invalid refresh token"));

		if (stored.isRevoked()) {
			refreshTokenRepository.revokeFamily(stored.getFamilyId());
			throw new ApiException(HttpStatus.UNAUTHORIZED.value(), "Unauthorized",
					"Refresh token reuse detected — please login again");
		}

		if (!stored.isUsable()) {
			stored.revoke();
			throw new ApiException(HttpStatus.UNAUTHORIZED.value(), "Unauthorized", "Refresh token expired");
		}

		User user = stored.getUser();
		if (!user.isEnabled() || user.isCurrentlyLocked()) {
			refreshTokenRepository.revokeAllForUser(user.getId());
			throw new ApiException(HttpStatus.UNAUTHORIZED.value(), "Unauthorized", "Account is not allowed to refresh");
		}

		AuthResponse response = issueTokens(user, stored.getFamilyId());

		// Rotate: revoke old token and point to the new one (looked up by hash of new raw token)
		String newHash = tokenHasher.sha256(response.refreshToken());
		RefreshToken newToken = refreshTokenRepository.findByTokenHash(newHash)
				.orElseThrow(() -> new ApiException(HttpStatus.INTERNAL_SERVER_ERROR.value(), "Error",
						"Failed to rotate refresh token"));
		stored.revoke(newToken.getId());

		return response;
	}

	@Transactional
	public void logout(String rawRefreshToken) {
		String hash = tokenHasher.sha256(rawRefreshToken);
		refreshTokenRepository.findByTokenHash(hash).ifPresent(token -> {
			token.revoke();
			refreshTokenRepository.save(token);
		});
	}

	@Transactional
	public void logoutAll(UUID userId) {
		refreshTokenRepository.revokeAllForUser(userId);
	}

	private AuthResponse issueTokens(User user, UUID familyId) {
		String accessToken = jwtService.generateAccessToken(user);
		String rawRefresh = tokenHasher.generateRawToken();
		String refreshHash = tokenHasher.sha256(rawRefresh);

		Instant expiresAt = Instant.now()
				.plusMillis(securityProperties.getJwt().getRefreshTokenExpirationMs());

		RefreshToken refreshToken = new RefreshToken(user, refreshHash, familyId, expiresAt);
		refreshTokenRepository.save(refreshToken);

		return new AuthResponse(
				accessToken,
				rawRefresh,
				"Bearer",
				securityProperties.getJwt().getAccessTokenExpirationMs(),
				new AuthResponse.UserInfo(user.getId(), user.getEmail(), user.getFullName(), user.getRole()));
	}
}
