package proxy

import (
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/gofiber/fiber/v2"
)

var httpClient = &http.Client{
	Timeout: 30 * time.Second,
}

// Forward proxies the incoming Fiber request to targetURL and writes the
// upstream response back to the client verbatim.
//
// targetURL should be the full base URL of the downstream service
// (e.g. "http://auth-service:9001"). The original request path and query
// string are preserved.
func Forward(targetURL string) fiber.Handler {
	return func(c *fiber.Ctx) error {
		upstream := targetURL + c.OriginalURL()

		req, err := http.NewRequestWithContext(
			c.Context(),
			c.Method(),
			upstream,
			c.Request().BodyStream(),
		)
		if err != nil {
			return c.Status(fiber.StatusBadGateway).JSON(fiber.Map{
				"error": fmt.Sprintf("failed to build upstream request: %s", err),
			})
		}

		// Copy all incoming headers (includes X-Tenant-ID etc set by auth middleware).
		c.Request().Header.VisitAll(func(k, v []byte) {
			req.Header.Set(string(k), string(v))
		})

		// Tell the upstream who the gateway is.
		req.Header.Set("X-Forwarded-By", "keydns-gateway")

		resp, err := httpClient.Do(req)
		if err != nil {
			return c.Status(fiber.StatusBadGateway).JSON(fiber.Map{
				"error": fmt.Sprintf("upstream unreachable: %s", err),
			})
		}
		defer resp.Body.Close()

		// Mirror response status and headers.
		c.Status(resp.StatusCode)
		for k, vals := range resp.Header {
			for _, v := range vals {
				c.Set(k, v)
			}
		}

		body, err := io.ReadAll(resp.Body)
		if err != nil {
			return c.Status(fiber.StatusBadGateway).JSON(fiber.Map{
				"error": "failed to read upstream response",
			})
		}

		return c.Send(body)
	}
}
