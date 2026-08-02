package com.example.mydemoapp.demoapp.auth.dto;

import java.util.UUID;

import com.example.mydemoapp.demoapp.user.Role;

public record AuthResponse(
		String accessToken,
		String refreshToken,
		String tokenType,
		long expiresInMs,
		UserInfo user) {

	public record UserInfo(UUID id, String email, String fullName, Role role) {
	}
}
