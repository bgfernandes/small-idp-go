package postgres

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/bgfernandes/small-idp-go/internal/session"
)

// SessionStore is a store for sessions.
type SessionStore struct {
	db  *sql.DB
	now func() time.Time
}

// NewSessionStore creates a new SessionStore.
func NewSessionStore(db *sql.DB, now func() time.Time) *SessionStore {
	if now == nil {
		panic("postgres: now is required")
	}
	return &SessionStore{db: db, now: now}
}

const sessionColumns = "id, auth_time, expires_at, user_id, created_at, deleted_at, updated_at"

// scanSession scans a session from a database row.
func scanSession(row *sql.Row) (session.Session, error) {
	s := session.Session{}
	var deletedAt sql.Null[time.Time]
	err := row.Scan(
		&s.ID,
		&s.AuthTime,
		&s.ExpiresAt,
		&s.UserID,
		&s.CreatedAt,
		&deletedAt,
		&s.UpdatedAt,
	)
	if err != nil {
		return session.Session{}, fmt.Errorf("scan session: %w", err)
	}
	if deletedAt.Valid {
		s.DeletedAt = &deletedAt.V
	}
	return s, nil
}

// Create creates a new session for a user and returns the session and token. This function should
// only be called after a successful authentication, and will panic if it doesn't receive a valid
// userID and expiresAt.
func (s *SessionStore) Create(
	ctx context.Context,
	userID string,
	expiresAt time.Time,
) (session.Session, string, error) {
	if userID == "" || expiresAt.IsZero() {
		panic("postgres: userID and expiresAt are required")
	}

	sessionID := rand.Text()
	token := rand.Text()
	tokenHash := hashSecret(token)

	query := `
	INSERT INTO sessions (id, auth_time, expires_at, token_hash, user_id)
	VALUES ($1, $2, $3, $4, $5)
	RETURNING ` + sessionColumns

	row := s.db.QueryRowContext(
		ctx,
		query,
		sessionID,
		s.now(),
		expiresAt,
		tokenHash,
		userID,
	)

	se, err := scanSession(row)
	if err != nil {
		return session.Session{}, "", fmt.Errorf("create session: %w", err)
	}
	return se, token, nil
}

// Authenticate gets a session by its token.
func (s *SessionStore) Authenticate(ctx context.Context, token string) (session.Session, error) {
	tokenHash := hashSecret(token)
	query := `
	SELECT ` + sessionColumns + `
	FROM sessions
	WHERE token_hash = $1
	AND expires_at > $2
	AND deleted_at IS NULL
	`
	row := s.db.QueryRowContext(ctx, query, tokenHash, s.now())

	se, err := scanSession(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return session.Session{}, session.ErrInvalidSession
		}
		return session.Session{}, fmt.Errorf("authenticate session: %w", err)
	}
	return se, nil
}

// UpdateAuthTimes updates the AuthTime and ExpiresAt of a session, and regenerates the token. It
// will return a session.ErrInvalidSession if the session is not found or was deleted, this can
// happen as a result of a race condition.
func (s *SessionStore) UpdateAuthTimes(
	ctx context.Context,
	sessionID string,
	expiresAt time.Time,
) (session.Session, string, error) {
	newToken := rand.Text()
	newTokenHash := hashSecret(newToken)

	query := `
	UPDATE sessions
	SET auth_time = $1, 
	    expires_at = $2,
	    token_hash = $3,
	    updated_at = now()
	WHERE id = $4
	      AND deleted_at IS NULL
	RETURNING ` + sessionColumns

	row := s.db.QueryRowContext(
		ctx,
		query,
		s.now(),
		expiresAt,
		newTokenHash,
		sessionID,
	)

	updatedSession, err := scanSession(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return session.Session{}, "", session.ErrInvalidSession
		}
		return session.Session{}, "", fmt.Errorf("update auth times: %w", err)
	}
	return updatedSession, newToken, nil
}

// Delete soft deletes a session by its ID. It is idempotent and will not return an error if the
// session is not found or was already deleted.
func (s *SessionStore) Delete(ctx context.Context, sessionID string) error {
	query := `
	UPDATE sessions
	SET deleted_at = $1,
	    updated_at = now()
	WHERE id = $2
	      AND deleted_at IS NULL
	`

	_, err := s.db.ExecContext(ctx, query, s.now(), sessionID)
	if err != nil {
		return fmt.Errorf("delete session: %w", err)
	}
	return nil
}
