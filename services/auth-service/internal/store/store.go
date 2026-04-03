package store

import (
	"context"
	"time"

	"github.com/keydns/auth-service/internal/model"
)

// Store defines all database operations needed by the auth service.
// The interface makes it straightforward to swap in a test double.
type Store interface {
	// Users
	CreateUser(ctx context.Context, email, passwordHash, name string) (*model.User, error)
	GetUserByEmail(ctx context.Context, email string) (*model.User, string, error) // returns user + passwordHash
	GetUserByID(ctx context.Context, id string) (*model.User, error)

	// Organizations
	CreateOrganization(ctx context.Context, name, slug string) (*model.Organization, error)

	// Members
	CreateMember(ctx context.Context, orgID, userID string, role model.Role) (*model.OrganizationMember, error)

	// Refresh tokens
	CreateRefreshToken(ctx context.Context, userID, tokenHash string, expiresAt time.Time) (*model.RefreshToken, error)
	GetRefreshToken(ctx context.Context, tokenHash string) (*model.RefreshToken, error)
	RevokeRefreshToken(ctx context.Context, tokenHash string) error
	RevokeAllUserRefreshTokens(ctx context.Context, userID string) error
}
