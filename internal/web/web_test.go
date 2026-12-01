package web

import (
	"context"
	"log/slog"
	"testing"
	"time"

	"github.com/bgfernandes/small-idp-go/internal/client"
	"github.com/bgfernandes/small-idp-go/internal/issuer"
	"github.com/bgfernandes/small-idp-go/internal/session"
	"github.com/bgfernandes/small-idp-go/internal/user"
)

type fakeSessionStore struct {
	authenticate    func(ctx context.Context, token string) (session.Session, error)
	create          func(ctx context.Context, userID string, expiresAt time.Time) (session.Session, string, error)
	delete          func(ctx context.Context, sessionID string) error
	updateAuthTimes func(ctx context.Context, sessionID string, expiresAt time.Time) (session.Session, string, error)
}

func (f *fakeSessionStore) Authenticate(
	ctx context.Context,
	token string,
) (session.Session, error) {
	return f.authenticate(ctx, token)
}

func (f *fakeSessionStore) Create(
	ctx context.Context,
	userID string,
	expiresAt time.Time,
) (session.Session, string, error) {
	return f.create(ctx, userID, expiresAt)
}

func (f *fakeSessionStore) Delete(ctx context.Context, sessionID string) error {
	return f.delete(ctx, sessionID)
}

func (f *fakeSessionStore) UpdateAuthTimes(
	ctx context.Context,
	sessionID string,
	expiresAt time.Time,
) (session.Session, string, error) {
	return f.updateAuthTimes(ctx, sessionID, expiresAt)
}

type fakeUserAuthenticator struct {
	authenticate func(ctx context.Context, email, password string) (user.User, error)
}

func (f *fakeUserAuthenticator) Authenticate(
	ctx context.Context,
	email, password string,
) (user.User, error) {
	return f.authenticate(ctx, email, password)
}

type fakeClientGetter struct {
	get func(ctx context.Context, clientID string) (client.Client, error)
}

func (f *fakeClientGetter) Get(
	ctx context.Context,
	clientID string,
) (client.Client, error) {
	return f.get(ctx, clientID)
}

func TestNewServerRequiredDependencies(t *testing.T) {
	t.Parallel()

	clientGetter := &fakeClientGetter{}
	sessionStore := &fakeSessionStore{}
	userAuthenticator := &fakeUserAuthenticator{}

	validIssuer, err := issuer.Parse("http://localhost:8080")
	if err != nil {
		t.Fatalf("failed to parse issuer: %v", err)
	}

	log := slog.New(slog.DiscardHandler)

	tests := []struct {
		name              string
		clientGetter      ClientGetter
		issuer            issuer.Issuer
		log               *slog.Logger
		now               func() time.Time
		sessionLifetime   time.Duration
		sessionStore      SessionStore
		userAuthenticator UserAuthenticator
		wantErr           bool
	}{
		{
			name:              "nil clientGetter",
			clientGetter:      nil,
			issuer:            validIssuer,
			log:               log,
			now:               time.Now,
			sessionLifetime:   time.Hour,
			sessionStore:      sessionStore,
			userAuthenticator: userAuthenticator,
			wantErr:           true,
		},
		{
			name:              "zero issuer",
			clientGetter:      clientGetter,
			issuer:            issuer.Issuer{},
			log:               log,
			now:               time.Now,
			sessionLifetime:   time.Hour,
			sessionStore:      sessionStore,
			userAuthenticator: userAuthenticator,
			wantErr:           true,
		},
		{
			name:              "nil logger",
			clientGetter:      clientGetter,
			issuer:            validIssuer,
			log:               nil,
			now:               time.Now,
			sessionLifetime:   time.Hour,
			sessionStore:      sessionStore,
			userAuthenticator: userAuthenticator,
			wantErr:           true,
		},
		{
			name:              "nil now",
			clientGetter:      clientGetter,
			issuer:            validIssuer,
			log:               log,
			now:               nil,
			sessionLifetime:   time.Hour,
			sessionStore:      sessionStore,
			userAuthenticator: userAuthenticator,
			wantErr:           true,
		},
		{
			name:              "zero session lifetime",
			clientGetter:      clientGetter,
			issuer:            validIssuer,
			log:               log,
			now:               time.Now,
			sessionLifetime:   0,
			sessionStore:      sessionStore,
			userAuthenticator: userAuthenticator,
			wantErr:           true,
		},
		{
			name:              "nil sessionStore",
			clientGetter:      clientGetter,
			issuer:            validIssuer,
			log:               log,
			now:               time.Now,
			sessionLifetime:   time.Hour,
			sessionStore:      nil,
			userAuthenticator: userAuthenticator,
			wantErr:           true,
		},
		{
			name:              "nil userAuthenticator",
			clientGetter:      clientGetter,
			issuer:            validIssuer,
			log:               log,
			now:               time.Now,
			sessionLifetime:   time.Hour,
			sessionStore:      sessionStore,
			userAuthenticator: nil,
			wantErr:           true,
		},
		{
			name:              "valid config",
			clientGetter:      clientGetter,
			issuer:            validIssuer,
			log:               log,
			now:               time.Now,
			sessionLifetime:   time.Hour,
			sessionStore:      sessionStore,
			userAuthenticator: userAuthenticator,
			wantErr:           false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, err := NewServer(Config{
				ClientGetter:      tt.clientGetter,
				Issuer:            tt.issuer,
				Log:               tt.log,
				Now:               tt.now,
				SessionLifetime:   tt.sessionLifetime,
				SessionStore:      tt.sessionStore,
				UserAuthenticator: tt.userAuthenticator,
			})
			if (err != nil) != tt.wantErr {
				t.Errorf("got error %v, want error %t", err, tt.wantErr)
			}
		})
	}
}

type testServerOptions struct {
	clientGetter      ClientGetter
	issuer            string
	now               func() time.Time
	sessionLifetime   time.Duration
	sessionStore      SessionStore
	userAuthenticator UserAuthenticator
}

func newTestServer(t *testing.T, opts testServerOptions) *Server {
	t.Helper()

	if opts.clientGetter == nil {
		opts.clientGetter = &fakeClientGetter{}
	}

	if opts.issuer == "" {
		opts.issuer = "http://localhost:8080"
	}

	if opts.now == nil {
		opts.now = time.Now
	}

	if opts.sessionLifetime <= 0 {
		opts.sessionLifetime = time.Hour
	}

	if opts.sessionStore == nil {
		opts.sessionStore = &fakeSessionStore{}
	}

	if opts.userAuthenticator == nil {
		opts.userAuthenticator = &fakeUserAuthenticator{}
	}

	i, err := issuer.Parse(opts.issuer)
	if err != nil {
		t.Fatalf("failed to parse issuer: %v", err)
	}

	log := slog.New(slog.DiscardHandler)

	if opts.userAuthenticator == nil {
		opts.userAuthenticator = &fakeUserAuthenticator{}
	}

	webServer, err := NewServer(
		Config{
			ClientGetter:      opts.clientGetter,
			Issuer:            i,
			Log:               log,
			Now:               opts.now,
			SessionLifetime:   opts.sessionLifetime,
			SessionStore:      opts.sessionStore,
			UserAuthenticator: opts.userAuthenticator,
		},
	)
	if err != nil {
		t.Fatalf("failed to create server: %v", err)
	}

	return webServer
}
