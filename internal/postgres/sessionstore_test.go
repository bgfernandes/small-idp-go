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

func TestSessionStoreUpdateAuthTimes(t *testing.T) {
	t.Parallel()

	db := pgtest.CreateTestDatabaseAndRunMigrations(t, testDatabasePrefix)

	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	future := now.Add(30 * time.Minute)

	userStore := postgres.NewUserStore(db, bcrypt.MinCost)
	sessionStore := postgres.NewSessionStore(db, func() time.Time { return now })
	futureSessionStore := postgres.NewSessionStore(db, func() time.Time { return future })

	u, err := userStore.Create(t.Context(), user.CreateParams{
		Email:    "test@example.com",
		Password: "password",
	})
	if err != nil {
		t.Fatalf("got error %v, want nil", err)
	}

	validSession, validToken, err := sessionStore.Create(t.Context(), u.ID, now.Add(time.Hour))
	if err != nil {
		t.Fatalf("got error %v, want nil", err)
	}

	expiredSession, expiredToken, err := sessionStore.Create(t.Context(), u.ID, now.Add(-time.Hour))
	if err != nil {
		t.Fatalf("got error %v, want nil", err)
	}

	deletedSession, deletedToken, err := sessionStore.Create(t.Context(), u.ID, now.Add(time.Hour))
	if err != nil {
		t.Fatalf("got error %v, want nil", err)
	}

	err = sessionStore.Delete(t.Context(), deletedSession.ID)
	if err != nil {
		t.Fatalf("got error %v, want nil", err)
	}

	tests := []struct {
		name      string
		session   session.Session
		token     string
		wantError error
	}{
		{
			name:    "valid session",
			session: validSession,
			token:   validToken,
		},
		{
			// This test demonstrates that updating the auth times doesn't care if the session
			// expired in between authentication and the update, as this would be a race
			// condition.
			name:    "expired session",
			session: expiredSession,
			token:   expiredToken,
		},
		{
			name:      "deleted session",
			session:   deletedSession,
			token:     deletedToken,
			wantError: session.ErrInvalidSession,
		},
		{
			name:      "invalid session",
			session:   session.Session{ID: "invalid-session"},
			token:     "invalid-token",
			wantError: session.ErrInvalidSession,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			gotSession, newToken, err := futureSessionStore.UpdateAuthTimes(
				t.Context(),
				tt.session.ID,
				future.Add(time.Hour),
			)
			if !errors.Is(err, tt.wantError) {
				t.Fatalf("got error %v, want %v", err, tt.wantError)
			}

			if err == nil {
				if gotSession.ID != tt.session.ID {
					t.Errorf("got session ID %v, want %v", gotSession.ID, tt.session.ID)
				}

				if !gotSession.AuthTime.Equal(future) {
					t.Errorf("got auth time %v, want %v", gotSession.AuthTime, future)
				}
				if !gotSession.ExpiresAt.Equal(future.Add(time.Hour)) {
					t.Errorf(
						"got expires at %v, want %v",
						gotSession.ExpiresAt,
						future.Add(time.Hour),
					)
				}

				// Authenticate with the new token should work
				authenticatedSession, err := futureSessionStore.Authenticate(t.Context(), newToken)
				if err != nil {
					t.Fatalf("got error %v, want nil", err)
				}
				if authenticatedSession.ID != gotSession.ID {
					t.Errorf("got session ID %v, want %v", authenticatedSession.ID, gotSession.ID)
				}

				// Authenticate with the old token should fail
				_, err = futureSessionStore.Authenticate(t.Context(), tt.token)
				if !errors.Is(err, session.ErrInvalidSession) {
					t.Fatalf("got error %v, want %v", err, session.ErrInvalidSession)
				}
			}
		})
	}
}

func TestSessionStoreDelete(t *testing.T) {
	t.Parallel()

	db := pgtest.CreateTestDatabaseAndRunMigrations(t, testDatabasePrefix)

	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	future := now.Add(30 * time.Minute)

	userStore := postgres.NewUserStore(db, bcrypt.MinCost)
	sessionStore := postgres.NewSessionStore(db, func() time.Time { return now })
	futureSessionStore := postgres.NewSessionStore(db, func() time.Time { return future })

	u, err := userStore.Create(t.Context(), user.CreateParams{
		Email:    "test@example.com",
		Password: "password",
	})
	if err != nil {
		t.Fatalf("got error %v, want nil", err)
	}

	validSession, validToken, err := sessionStore.Create(t.Context(), u.ID, now.Add(time.Hour))
	if err != nil {
		t.Fatalf("got error %v, want nil", err)
	}

	expiredSession, expiredToken, err := sessionStore.Create(t.Context(), u.ID, now.Add(-time.Hour))
	if err != nil {
		t.Fatalf("got error %v, want nil", err)
	}

	deletedSession, deletedToken, err := sessionStore.Create(t.Context(), u.ID, now.Add(time.Hour))
	if err != nil {
		t.Fatalf("got error %v, want nil", err)
	}

	err = sessionStore.Delete(t.Context(), deletedSession.ID)
	if err != nil {
		t.Fatalf("got error %v, want nil", err)
	}

	tests := []struct {
		name          string
		session       session.Session
		token         string
		wantDeletedAt time.Time
	}{
		{
			name:          "valid session",
			session:       validSession,
			token:         validToken,
			wantDeletedAt: future,
		},
		{
			// Similar to update auth times, deleting the session doesn't care if the session
			// expired in between authentication and the delete, as this would be a race
			// condition.
			name:          "expired session",
			session:       expiredSession,
			token:         expiredToken,
			wantDeletedAt: future,
		},
		{
			name:          "deleted session",
			session:       deletedSession,
			token:         deletedToken,
			wantDeletedAt: now,
		},
		{
			name:          "invalid session",
			session:       session.Session{ID: "invalid-session"},
			token:         "invalid-token",
			wantDeletedAt: time.Time{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			err := futureSessionStore.Delete(t.Context(), tt.session.ID)

			if err != nil {
				t.Fatalf("got error %v, want nil", err)
			}

			_, err = sessionStore.Authenticate(t.Context(), tt.token)
			if !errors.Is(err, session.ErrInvalidSession) {
				t.Fatalf("got error %v, want %v", err, session.ErrInvalidSession)
			}

			if !tt.wantDeletedAt.IsZero() {
				row := db.QueryRowContext(
					t.Context(),
					"select deleted_at from sessions where id = $1",
					tt.session.ID,
				)
				var deletedAt time.Time
				err = row.Scan(&deletedAt)
				if err != nil {
					t.Fatalf("got error %v, want nil", err)
				}
				if !deletedAt.Equal(tt.wantDeletedAt) {
					t.Errorf("got deleted at %v, want %v", deletedAt, tt.wantDeletedAt)
				}
			}
		})
	}
}
