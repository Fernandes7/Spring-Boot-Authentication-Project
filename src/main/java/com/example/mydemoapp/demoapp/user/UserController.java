package com.example.mydemoapp.demoapp.user;

import java.util.Map;
import java.util.UUID;

import org.springframework.http.HttpStatus;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import com.example.mydemoapp.demoapp.common.ApiException;

@RestController
@RequestMapping("/api/v1")
public class UserController {

	private final UserRepository userRepository;

	public UserController(UserRepository userRepository) {
		this.userRepository = userRepository;
	}

	/** Any authenticated user */
	@GetMapping("/me")
	public Map<String, Object> me(Authentication authentication) {
		UUID userId = UUID.fromString(authentication.getName());
		User user = userRepository.findById(userId)
				.orElseThrow(() -> new ApiException(HttpStatus.NOT_FOUND.value(), "Not Found", "User not found"));

		return Map.of(
				"id", user.getId(),
				"email", user.getEmail(),
				"fullName", user.getFullName(),
				"role", user.getRole().name());
	}

	/** ADMIN only (also enforced in SecurityConfig for /api/v1/admin/**) */
	@GetMapping("/admin/dashboard")
	public Map<String, String> adminDashboard() {
		return Map.of("message", "Welcome Admin — this endpoint requires ROLE_ADMIN");
	}
}
