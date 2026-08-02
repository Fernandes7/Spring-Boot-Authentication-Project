package com.example.mydemoapp.demoapp.user;

import java.time.Instant;
import java.util.Collection;
import java.util.List;
import java.util.UUID;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Id;
import jakarta.persistence.PrePersist;
import jakarta.persistence.PreUpdate;
import jakarta.persistence.Table;

import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;

@Entity
@Table(name = "users")
public class User implements UserDetails {

	@Id
	private UUID id;

	@Column(nullable = false, unique = true, length = 320)
	private String email;

	@Column(name = "password_hash", nullable = false, length = 100)
	private String passwordHash;

	@Column(name = "full_name", nullable = false, length = 120)
	private String fullName;

	@Enumerated(EnumType.STRING)
	@Column(nullable = false, length = 32)
	private Role role;

	@Column(nullable = false)
	private boolean enabled = true;

	@Column(name = "locked_until")
	private Instant lockedUntil;

	@Column(name = "failed_attempts", nullable = false)
	private int failedAttempts = 0;

	@Column(name = "created_at", nullable = false)
	private Instant createdAt;

	@Column(name = "updated_at", nullable = false)
	private Instant updatedAt;

	protected User() {
	}

	public User(String email, String passwordHash, String fullName, Role role) {
		this.id = UUID.randomUUID();
		this.email = email.toLowerCase().trim();
		this.passwordHash = passwordHash;
		this.fullName = fullName.trim();
		this.role = role;
	}

	@PrePersist
	void onCreate() {
		Instant now = Instant.now();
		createdAt = now;
		updatedAt = now;
	}

	@PreUpdate
	void onUpdate() {
		updatedAt = Instant.now();
	}

	public boolean isCurrentlyLocked() {
		return lockedUntil != null && Instant.now().isBefore(lockedUntil);
	}

	public void registerFailedLogin(int maxAttempts, int lockMinutes) {
		failedAttempts++;
		if (failedAttempts >= maxAttempts) {
			lockedUntil = Instant.now().plusSeconds(lockMinutes * 60L);
			failedAttempts = 0;
		}
	}

	public void registerSuccessfulLogin() {
		failedAttempts = 0;
		lockedUntil = null;
	}

	@Override
	public Collection<? extends GrantedAuthority> getAuthorities() {
		return List.of(new SimpleGrantedAuthority("ROLE_" + role.name()));
	}

	@Override
	public String getPassword() {
		return passwordHash;
	}

	@Override
	public String getUsername() {
		return email;
	}

	@Override
	public boolean isAccountNonExpired() {
		return true;
	}

	@Override
	public boolean isAccountNonLocked() {
		return !isCurrentlyLocked();
	}

	@Override
	public boolean isCredentialsNonExpired() {
		return true;
	}

	@Override
	public boolean isEnabled() {
		return enabled;
	}

	public UUID getId() {
		return id;
	}

	public String getEmail() {
		return email;
	}

	public String getFullName() {
		return fullName;
	}

	public Role getRole() {
		return role;
	}

	public Instant getCreatedAt() {
		return createdAt;
	}

	public Instant getLockedUntil() {
		return lockedUntil;
	}

	public int getFailedAttempts() {
		return failedAttempts;
	}

	public void setEnabled(boolean enabled) {
		this.enabled = enabled;
	}
}
