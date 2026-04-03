package proxy

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/gofiber/fiber/v2"
)

var httpClient = &http.Client{
	Timeout: 30 * time.Second,
}

// Forward proxies the incoming Fiber request to targetURL after removing the
// matched gateway route prefix from the request path.
//
// targetURL should be the full base URL of the downstream service
// (e.g. "http://auth-service:9001"). stripPrefix should be the public route
// prefix mounted in the gateway, such as "/api/v1/auth".
func Forward(targetURL, stripPrefix string) fiber.Handler {
	return func(c *fiber.Ctx) error {
		upstreamPath := strings.TrimPrefix(c.Path(), stripPrefix)
		if upstreamPath == "" {
			upstreamPath = "/"
		} else if !strings.HasPrefix(upstreamPath, "/") {
			upstreamPath = "/" + upstreamPath
		}

		upstream := strings.TrimRight(targetURL, "/") + upstreamPath
		if query := c.Context().QueryArgs().String(); len(query) > 0 {
			upstream += "?" + string(query)
		}

		req, err := http.NewRequestWithContext(
			c.Context(),
			c.Method(),
			upstream,
			bytes.NewReader(c.Body()),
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
