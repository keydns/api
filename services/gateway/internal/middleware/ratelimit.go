package middleware

import (
	"fmt"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/gofiber/fiber/v2/middleware/limiter"
)

// RateLimit returns a per-IP rate limiter allowing max requests per second.
func RateLimit(maxPerSecond int) fiber.Handler {
	return limiter.New(limiter.Config{
		Max:        maxPerSecond,
		Expiration: 1 * time.Second,
		KeyGenerator: func(c *fiber.Ctx) string {
			// Prefer real IP behind a proxy/load-balancer.
			if ip := c.Get("X-Forwarded-For"); ip != "" {
				return ip
			}
			return c.IP()
		},
		LimitReached: func(c *fiber.Ctx) error {
			return c.Status(fiber.StatusTooManyRequests).JSON(fiber.Map{
				"error": fmt.Sprintf("rate limit exceeded: max %d req/s", maxPerSecond),
			})
		},
	})
}
