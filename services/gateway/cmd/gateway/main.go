package main

import (
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/gofiber/fiber/v2/middleware/compress"
	"github.com/gofiber/fiber/v2/middleware/cors"
	"github.com/gofiber/fiber/v2/middleware/recover"
	"github.com/keydns/api/internal/config"
	"github.com/keydns/api/internal/middleware"
	"github.com/keydns/api/internal/router"
)

func main() {
	cfg, err := config.Load()
	if err != nil {
		log.Fatalf("config error: %v", err)
	}

	app := fiber.New(fiber.Config{
		AppName:      "keydns-gateway",
		ReadTimeout:  30 * time.Second,
		WriteTimeout: 30 * time.Second,
		// Return structured JSON on unhandled errors.
		ErrorHandler: func(c *fiber.Ctx, err error) error {
			code := fiber.StatusInternalServerError
			if e, ok := err.(*fiber.Error); ok {
				code = e.Code
			}
			return c.Status(code).JSON(fiber.Map{"error": err.Error()})
		},
	})

	// ── Global middleware ─────────────────────────────────────────────────────
	app.Use(recover.New())           // recover from panics
	app.Use(middleware.Logger())     // request logging
	app.Use(compress.New())          // gzip responses
	app.Use(cors.New(cors.Config{    // CORS
		AllowOrigins: "*",
		AllowHeaders: "Origin, Content-Type, Accept, Authorization",
		AllowMethods: "GET, POST, PUT, PATCH, DELETE, OPTIONS",
	}))
	app.Use(middleware.RateLimit(cfg.RateLimit)) // per-IP rate limiting

	// ── Routes ────────────────────────────────────────────────────────────────
	router.Register(app, cfg)

	// ── Graceful shutdown ─────────────────────────────────────────────────────
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, os.Interrupt, syscall.SIGTERM)

	go func() {
		<-quit
		log.Println("shutting down gateway…")
		if err := app.Shutdown(); err != nil {
			log.Printf("shutdown error: %v", err)
		}
	}()

	addr := ":" + cfg.Port
	log.Printf("keydns gateway listening on %s", addr)
	if err := app.Listen(addr); err != nil {
		log.Fatalf("listen error: %v", err)
	}
}
