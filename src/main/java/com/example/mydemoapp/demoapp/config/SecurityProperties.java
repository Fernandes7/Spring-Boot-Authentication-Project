package com.example.mydemoapp.demoapp.config;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.NestedConfigurationProperty;

@ConfigurationProperties(prefix = "app.security")
public class SecurityProperties {

	@NestedConfigurationProperty
	private Jwt jwt = new Jwt();

	@NestedConfigurationProperty
	private Cors cors = new Cors();

	private int maxFailedAttempts = 5;
	private int lockDurationMinutes = 15;

	public Jwt getJwt() {
		return jwt;
	}

	public void setJwt(Jwt jwt) {
		this.jwt = jwt;
	}

	public Cors getCors() {
		return cors;
	}

	public void setCors(Cors cors) {
		this.cors = cors;
	}

	public int getMaxFailedAttempts() {
		return maxFailedAttempts;
	}

	public void setMaxFailedAttempts(int maxFailedAttempts) {
		this.maxFailedAttempts = maxFailedAttempts;
	}

	public int getLockDurationMinutes() {
		return lockDurationMinutes;
	}

	public void setLockDurationMinutes(int lockDurationMinutes) {
		this.lockDurationMinutes = lockDurationMinutes;
	}

	public static class Jwt {
		private String secret;
		private long accessTokenExpirationMs = 900_000;
		private long refreshTokenExpirationMs = 604_800_000;
		private String issuer = "demoapp";

		public String getSecret() {
			return secret;
		}

		public void setSecret(String secret) {
			this.secret = secret;
		}

		public long getAccessTokenExpirationMs() {
			return accessTokenExpirationMs;
		}

		public void setAccessTokenExpirationMs(long accessTokenExpirationMs) {
			this.accessTokenExpirationMs = accessTokenExpirationMs;
		}

		public long getRefreshTokenExpirationMs() {
			return refreshTokenExpirationMs;
		}

		public void setRefreshTokenExpirationMs(long refreshTokenExpirationMs) {
			this.refreshTokenExpirationMs = refreshTokenExpirationMs;
		}

		public String getIssuer() {
			return issuer;
		}

		public void setIssuer(String issuer) {
			this.issuer = issuer;
		}
	}

	public static class Cors {
		private String allowedOrigins = "http://localhost:3000";

		public String getAllowedOrigins() {
			return allowedOrigins;
		}

		public void setAllowedOrigins(String allowedOrigins) {
			this.allowedOrigins = allowedOrigins;
		}
	}
}
