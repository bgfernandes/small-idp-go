//go:build integration

package postgres_test

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/bgfernandes/small-idp-go/internal/postgres"
	"github.com/bgfernandes/small-idp-go/internal/postgres/pgtest"
	"github.com/bgfernandes/small-idp-go/internal/session"
	"github.com/bgfernandes/small-idp-go/internal/user"
	"golang.org/x/crypto/bcrypt"
)

func TestSessionStoreCreateAndAuthenticate(t *testing.T) {
	t.Parallel()

	db := pgtest.CreateTestDatabaseAndRunMigrations(t, testDatabasePrefix)

	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

	userStore := postgres.NewUserStore(db, bcrypt.MinCost)
	sessionStore := postgres.NewSessionStore(db, func() time.Time { return now })

	u, err := userStore.Create(t.Context(), user.CreateParams{
		Email:    "test@example.com",
		Password: "password",
	})
	if err != nil {
		t.Fatalf("got error %v, want nil", err)
	}

	expiresAt := now.Add(time.Hour)

	createdSession, token, err := sessionStore.Create(t.Context(), u.ID, expiresAt)
	if err != nil {
		t.Fatalf("got error %v, want nil", err)
	}

	if createdSession.ID == "" {
		t.Errorf("got empty session ID")
	}
	if !createdSession.AuthTime.Equal(now) {
		t.Errorf("got auth time %v, want %v", createdSession.AuthTime, now)
	}
	if createdSession.UserID != u.ID {
		t.Errorf("got user ID %v, want %v", createdSession.UserID, u.ID)
	}
	if !createdSession.ExpiresAt.Equal(expiresAt) {
		t.Errorf("got expires at %v, want %v", createdSession.ExpiresAt, expiresAt)
	}
	if createdSession.DeletedAt != nil {
		t.Errorf("got deleted at %v, want nil", createdSession.DeletedAt)
	}

	gotSession, err := sessionStore.Authenticate(t.Context(), token)
	if err != nil {
		t.Fatalf("got error %v, want nil", err)
	}

	if !reflect.DeepEqual(gotSession, createdSession) {
		t.Errorf("got session %v, want %v", gotSession, createdSession)
	}

	// Check that the token was stored as a hash
	query := `
		SELECT token_hash
		FROM sessions
		WHERE id = $1
	`
	var tokenHash string
	err = db.QueryRowContext(t.Context(), query, createdSession.ID).Scan(&tokenHash)
	if err != nil {
		t.Fatalf("got error %v, want nil", err)
	}

	secretHashBytes := sha256.Sum256([]byte(token))
	secretHash := hex.EncodeToString(secretHashBytes[:])

	if tokenHash == "" {
		t.Errorf("got empty token hash")
	}
	if tokenHash != secretHash {
		t.Errorf("got token hash %v, want %v", tokenHash, secretHash)
	}
}

func TestSessionStoreAuthenticate(t *testing.T) {
	t.Parallel()

	db := pgtest.CreateTestDatabaseAndRunMigrations(t, testDatabasePrefix)

	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

	userStore := postgres.NewUserStore(db, bcrypt.MinCost)
	sessionStore := postgres.NewSessionStore(db, func() time.Time { return now })

	u, err := userStore.Create(t.Context(), user.CreateParams{
		Email:    "test@example.com",
		Password: "password",
	})
	if err != nil {
		t.Fatalf("got error %v, want nil", err)
	}

	expiresAt := now.Add(time.Hour)

	_, validToken, err := sessionStore.Create(t.Context(), u.ID, expiresAt)
	if err != nil {
		t.Fatalf("got error %v, want nil", err)
	}

	_, expiredToken, err := sessionStore.Create(
		t.Context(),
		u.ID,
		now.Add(-time.Hour),
	)
	if err != nil {
		t.Fatalf("got error %v, want nil", err)
	}

	deletedSession, deletedToken, err := sessionStore.Create(
		t.Context(),
		u.ID,
		expiresAt.Add(time.Hour),
	)
	if err != nil {
		t.Fatalf("got error %v, want nil", err)
	}

	_, err = db.ExecContext(
		t.Context(),
		"update sessions set deleted_at = now() where id = $1",
		deletedSession.ID,
	)
	if err != nil {
		t.Fatalf("got error %v, want nil", err)
	}

	tests := []struct {
		name      string
		token     string
		wantError error
	}{
		{
			name:      "valid token",
			token:     validToken,
			wantError: nil,
		},
		{
			name:      "invalid token",
			token:     "invalid-token",
			wantError: session.ErrInvalidSession,
		},
		{
			name:      "expired session",
			token:     expiredToken,
			wantError: session.ErrInvalidSession,
		},
		{
			name:      "deleted session",
			token:     deletedToken,
			wantError: session.ErrInvalidSession,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			_, err := sessionStore.Authenticate(t.Context(), tt.token)
			if !errors.Is(err, tt.wantError) {
				t.Fatalf("got error %v, want %v", err, tt.wantError)
			}
		})
	}
}
