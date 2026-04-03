package config

import (
	"fmt"
	"os"
	"strconv"
	"time"
)

type Config struct {
	Port string

	DatabaseURL string

	JWTSecret            string
	JWTAccessExpiresIn   time.Duration
	JWTRefreshExpiresIn  time.Duration

	BcryptRounds int
}

func Load() (*Config, error) {
	cfg := &Config{
		Port:                getEnv("PORT", "9001"),
		DatabaseURL:         getEnv("DATABASE_URL", ""),
		JWTSecret:           getEnv("JWT_SECRET", ""),
		JWTAccessExpiresIn:  getDuration("JWT_ACCESS_EXPIRES_IN", 15*time.Minute),
		JWTRefreshExpiresIn: getDuration("JWT_REFRESH_EXPIRES_IN", 7*24*time.Hour),
		BcryptRounds:        getEnvInt("BCRYPT_ROUNDS", 12),
	}

	if cfg.DatabaseURL == "" {
		return nil, fmt.Errorf("DATABASE_URL is required")
	}
	if cfg.JWTSecret == "" {
		return nil, fmt.Errorf("JWT_SECRET is required")
	}
	if len(cfg.JWTSecret) < 32 {
		return nil, fmt.Errorf("JWT_SECRET must be at least 32 characters")
	}

	return cfg, nil
}

func getEnv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func getEnvInt(key string, fallback int) int {
	if v := os.Getenv(key); v != "" {
		if i, err := strconv.Atoi(v); err == nil {
			return i
		}
	}
	return fallback
}

func getDuration(key string, fallback time.Duration) time.Duration {
	if v := os.Getenv(key); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			return d
		}
	}
	return fallback
}
