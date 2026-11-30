// Package session provides a session type.
package session

import (
	"errors"
	"time"
)

// Session is a logged-in user session.
type Session struct {
	ID        string
	AuthTime  time.Time
	ExpiresAt time.Time
	UserID    string
	CreatedAt time.Time
	DeletedAt *time.Time // nullable
	UpdatedAt time.Time
}

// ErrInvalidSession is returned when a session is not found, has expired, or has been deleted.
var ErrInvalidSession = errors.New("invalid session")
