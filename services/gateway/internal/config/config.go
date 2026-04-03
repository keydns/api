package config

import (
	"fmt"
	"os"
	"strconv"
)

// Config holds all gateway configuration loaded from environment variables.
type Config struct {
	Port        string
	JWTSecret   string
	RateLimit   int // requests per second per IP

	// Downstream service base URLs
	AuthServiceURL   string
	TenantServiceURL string
	ZoneServiceURL   string
	RecordServiceURL string
	AuditServiceURL  string
}

// Load reads configuration from environment variables and returns a Config.
// Missing required values cause an error.
func Load() (*Config, error) {
	cfg := &Config{
		Port:             getEnv("PORT", "8080"),
		JWTSecret:        getEnv("JWT_SECRET", ""),
		RateLimit:        getEnvInt("RATE_LIMIT", 100),
		AuthServiceURL:   getEnv("AUTH_SERVICE_URL", ""),
		TenantServiceURL: getEnv("TENANT_SERVICE_URL", ""),
		ZoneServiceURL:   getEnv("ZONE_SERVICE_URL", ""),
		RecordServiceURL: getEnv("RECORD_SERVICE_URL", ""),
		AuditServiceURL:  getEnv("AUDIT_SERVICE_URL", ""),
	}

	if cfg.JWTSecret == "" {
		return nil, fmt.Errorf("JWT_SECRET is required")
	}
	if cfg.AuthServiceURL == "" {
		return nil, fmt.Errorf("AUTH_SERVICE_URL is required")
	}
	if cfg.TenantServiceURL == "" {
		return nil, fmt.Errorf("TENANT_SERVICE_URL is required")
	}
	if cfg.ZoneServiceURL == "" {
		return nil, fmt.Errorf("ZONE_SERVICE_URL is required")
	}
	if cfg.RecordServiceURL == "" {
		return nil, fmt.Errorf("RECORD_SERVICE_URL is required")
	}
	if cfg.AuditServiceURL == "" {
		return nil, fmt.Errorf("AUDIT_SERVICE_URL is required")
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
