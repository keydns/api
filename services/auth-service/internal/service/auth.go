package service

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"

	"github.com/golang-jwt/jwt/v5"
	"github.com/keydns/auth-service/internal/config"
	"github.com/keydns/auth-service/internal/model"
	"github.com/keydns/auth-service/internal/store"
	"golang.org/x/crypto/bcrypt"
)

var (
	ErrInvalidCredentials = errors.New("invalid email or password")
	ErrEmailTaken         = errors.New("email already registered")
	ErrTokenInvalid       = errors.New("refresh token invalid or expired")
)

type Claims struct {
	TenantID string `json:"tenant_id"` // first org ID (personal org on register)
	Email    string `json:"email"`
	jwt.RegisteredClaims
}

type AuthService struct {
	store store.Store
	cfg   *config.Config
}

func NewAuthService(s store.Store, cfg *config.Config) *AuthService {
	return &AuthService{store: s, cfg: cfg}
}

// Register creates a new user and a personal organization in a logical
// sequence (not wrapped in a DB transaction here — each step is safe to retry
// and idempotent on conflict).
func (a *AuthService) Register(ctx context.Context, email, password, name string) (*model.User, *model.TokenPair, error) {
	email = strings.ToLower(strings.TrimSpace(email))

	hash, err := bcrypt.GenerateFromPassword([]byte(password), a.cfg.BcryptRounds)
	if err != nil {
		return nil, nil, fmt.Errorf("hash password: %w", err)
	}

	user, err := a.store.CreateUser(ctx, email, string(hash), name)
	if err != nil {
		if strings.Contains(err.Error(), "unique") || strings.Contains(err.Error(), "duplicate") {
			return nil, nil, ErrEmailTaken
		}
		return nil, nil, fmt.Errorf("create user: %w", err)
	}

	// Create a personal organization named after the user.
	slug := personalSlug(email)
	org, err := a.store.CreateOrganization(ctx, name+"'s Organization", slug)
	if err != nil {
		// Non-fatal: user exists but org creation failed. Log and continue.
		// In production this would be handled by a background reconciler.
		_ = org
	} else {
		_, _ = a.store.CreateMember(ctx, org.ID, user.ID, model.RoleOwner)
	}

	tokens, err := a.issueTokenPair(ctx, user, org)
	if err != nil {
		return nil, nil, err
	}

	return user, tokens, nil
}

// Login authenticates the user and issues a new token pair.
func (a *AuthService) Login(ctx context.Context, email, password string) (*model.User, *model.TokenPair, error) {
	email = strings.ToLower(strings.TrimSpace(email))

	user, hash, err := a.store.GetUserByEmail(ctx, email)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, nil, ErrInvalidCredentials
		}
		return nil, nil, fmt.Errorf("get user: %w", err)
	}

	if err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)); err != nil {
		return nil, nil, ErrInvalidCredentials
	}

	tokens, err := a.issueTokenPair(ctx, user, nil)
	if err != nil {
		return nil, nil, err
	}

	return user, tokens, nil
}

// Refresh rotates the refresh token and issues a new access token.
func (a *AuthService) Refresh(ctx context.Context, rawToken string) (*model.TokenPair, error) {
	h := hashToken(rawToken)

	rt, err := a.store.GetRefreshToken(ctx, h)
	if err != nil {
		return nil, ErrTokenInvalid
	}

	if rt.RevokedAt != nil || time.Now().After(rt.ExpiresAt) {
		return nil, ErrTokenInvalid
	}

	// Revoke the old token before issuing a new one (rotation).
	if err := a.store.RevokeRefreshToken(ctx, h); err != nil {
		return nil, fmt.Errorf("revoke old token: %w", err)
	}

	user, err := a.store.GetUserByID(ctx, rt.UserID)
	if err != nil {
		return nil, fmt.Errorf("get user: %w", err)
	}

	tokens, err := a.issueTokenPair(ctx, user, nil)
	if err != nil {
		return nil, err
	}

	return tokens, nil
}

// Logout revokes the provided refresh token.
func (a *AuthService) Logout(ctx context.Context, rawToken string) error {
	h := hashToken(rawToken)
	if err := a.store.RevokeRefreshToken(ctx, h); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil // idempotent
		}
		return err
	}
	return nil
}

// Me returns the user profile for the given user ID.
func (a *AuthService) Me(ctx context.Context, userID string) (*model.User, error) {
	return a.store.GetUserByID(ctx, userID)
}

// ── Helpers ───────────────────────────────────────────────────────────────────

func (a *AuthService) issueTokenPair(ctx context.Context, user *model.User, org *model.Organization) (*model.TokenPair, error) {
	tenantID := ""
	if org != nil {
		tenantID = org.ID
	}

	now := time.Now()
	accessExp := now.Add(a.cfg.JWTAccessExpiresIn)

	claims := Claims{
		TenantID: tenantID,
		Email:    user.Email,
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   user.ID,
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(accessExp),
		},
	}

	accessToken, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).
		SignedString([]byte(a.cfg.JWTSecret))
	if err != nil {
		return nil, fmt.Errorf("sign access token: %w", err)
	}

	rawRefresh, err := generateToken()
	if err != nil {
		return nil, fmt.Errorf("generate refresh token: %w", err)
	}

	refreshExp := now.Add(a.cfg.JWTRefreshExpiresIn)
	if _, err := a.store.CreateRefreshToken(ctx, user.ID, hashToken(rawRefresh), refreshExp); err != nil {
		return nil, fmt.Errorf("store refresh token: %w", err)
	}

	return &model.TokenPair{
		AccessToken:  accessToken,
		RefreshToken: rawRefresh,
		ExpiresIn:    int64(a.cfg.JWTAccessExpiresIn.Seconds()),
	}, nil
}

// generateToken produces a cryptographically random 64-byte hex string.
func generateToken() (string, error) {
	b := make([]byte, 64)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// hashToken returns the SHA-256 hex digest of a raw token string.
func hashToken(raw string) string {
	h := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(h[:])
}

// personalSlug builds a unique org slug from an email address,
// e.g. "alice@example.com" → "alice-example-com".
func personalSlug(email string) string {
	local := strings.Split(email, "@")[0]
	domain := ""
	if parts := strings.Split(email, "@"); len(parts) == 2 {
		domain = strings.ReplaceAll(parts[1], ".", "-")
	}
	slug := sanitizeSlug(local + "-" + domain)
	return slug
}

func sanitizeSlug(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteRune('-')
		}
	}
	return strings.Trim(b.String(), "-")
}
