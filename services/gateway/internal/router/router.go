package router

import (
	"github.com/gofiber/fiber/v2"
	"github.com/keydns/api/internal/config"
	"github.com/keydns/api/internal/middleware"
	"github.com/keydns/api/internal/proxy"
)

// Register mounts all gateway routes onto the Fiber app.
//
// Route layout:
//
//	POST   /api/v1/auth/register   → auth-service   (public)
//	POST   /api/v1/auth/login      → auth-service   (public)
//	POST   /api/v1/auth/refresh    → auth-service   (public)
//	*      /api/v1/auth/*          → auth-service   (protected)
//
//	*      /api/v1/tenants/*       → tenant-service (protected)
//	*      /api/v1/zones/*         → zone-service   (protected)
//	*      /api/v1/records/*       → record-service (protected)
//	*      /api/v1/audit/*         → audit-service  (protected)
func Register(app *fiber.App, cfg *config.Config) {
	authPrefix := "/api/v1/auth"
	tenantPrefix := "/api/v1/tenants"
	zonePrefix := "/api/v1/zones"
	recordPrefix := "/api/v1/records"
	auditPrefix := "/api/v1/audit"

	api := app.Group("/api/v1")

	// ── Public auth routes ────────────────────────────────────────────────────
	authPublic := api.Group("/auth")
	authPublic.Post("/register", proxy.Forward(cfg.AuthServiceURL, authPrefix))
	authPublic.Post("/login", proxy.Forward(cfg.AuthServiceURL, authPrefix))
	authPublic.Post("/refresh", proxy.Forward(cfg.AuthServiceURL, authPrefix))

	// ── JWT-protected routes ──────────────────────────────────────────────────
	jwtGuard := middleware.JWT(cfg.JWTSecret)

	// Remaining auth routes (e.g. /auth/me, /auth/logout, API-key management)
	api.All("/auth/*", jwtGuard, proxy.Forward(cfg.AuthServiceURL, authPrefix))

	// Tenant & user management
	api.All("/tenants/*", jwtGuard, proxy.Forward(cfg.TenantServiceURL, tenantPrefix))

	// DNS zones
	api.All("/zones/*", jwtGuard, proxy.Forward(cfg.ZoneServiceURL, zonePrefix))

	// DNS records
	api.All("/records/*", jwtGuard, proxy.Forward(cfg.RecordServiceURL, recordPrefix))

	// Audit log (read-only for most users, enforced inside the service)
	api.All("/audit/*", jwtGuard, proxy.Forward(cfg.AuditServiceURL, auditPrefix))

	// ── Health check ─────────────────────────────────────────────────────────
	app.Get("/health", func(c *fiber.Ctx) error {
		return c.JSON(fiber.Map{"status": "ok"})
	})
}
