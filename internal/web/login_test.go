package web

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/bgfernandes/small-idp-go/internal/session"
	"github.com/bgfernandes/small-idp-go/internal/user"
)

func assertHTMLTemplate(
	t *testing.T,
	rec *httptest.ResponseRecorder,
	wantStatus int,
	wantStrings []string,
	dontWantStrings []string,
) {
	t.Helper()

	if rec.Code != wantStatus {
		t.Errorf("got code %d, want %d", rec.Code, wantStatus)
	}

	if rec.Header().Get("Content-Type") != "text/html; charset=utf-8" {
		t.Errorf(
			"got Content-Type %q, want Content-Type %q",
			rec.Header().Get("Content-Type"),
			"text/html; charset=utf-8",
		)
	}

	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Errorf(
			"got Cache-Control %q, want Cache-Control %q",
			rec.Header().Get("Cache-Control"),
			"no-store",
		)
	}

	if rec.Header().Get("X-Frame-Options") != "DENY" {
		t.Errorf(
			"got X-Frame-Options %q, want X-Frame-Options %q",
			rec.Header().Get("X-Frame-Options"),
			"DENY",
		)
	}

	body := rec.Body.String()
	for _, wantString := range wantStrings {
		if !strings.Contains(body, wantString) {
			t.Errorf("got body %q, want body to contain %q", body, wantString)
		}
	}
	for _, dontWantString := range dontWantStrings {
		if strings.Contains(body, dontWantString) {
			t.Errorf("got body %q, want body to not contain %q", body, dontWantString)
		}
	}
}

func TestGetLogin(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		issuer     string
		wantAction string
	}{
		{
			name:       "basic",
			issuer:     "https://idp.example.com",
			wantAction: "/login",
		},
		{
			name:       "with path",
			issuer:     "https://idp.example.com/path",
			wantAction: "/path/login",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			server := newTestServer(t, testServerOptions{issuer: tt.issuer})

			req := httptest.NewRequest(http.MethodGet, "/login", nil)
			rec := httptest.NewRecorder()
			server.Routes().ServeHTTP(rec, req)

			assertHTMLTemplate(
				t,
				rec,
				http.StatusOK,
				[]string{"<form action=\"" + tt.wantAction + "\"", "Login"},
				nil,
			)
		})
	}
}

func TestGetLoginBehindPrefixStrippingProxy(t *testing.T) {
	t.Parallel()

	webServer := newTestServer(t, testServerOptions{issuer: "http://localhost:8080/tenant"})

	req := httptest.NewRequest(
		http.MethodGet,
		"/tenant/login",
		nil,
	)
	rec := httptest.NewRecorder()
	http.StripPrefix("/tenant", webServer.Routes()).ServeHTTP(rec, req)

	assertHTMLTemplate(
		t,
		rec,
		http.StatusOK,
		[]string{"<form action=\"/tenant/login\"", "Login"},
		nil,
	)
}

func TestPostLoginInvalidContentType(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		contentType string
	}{
		{name: "<empty string>", contentType: ""},
		{name: "application/json", contentType: "application/json"},
		{name: "text/plain", contentType: "text/plain"},
		{name: "multipart/form-data", contentType: "multipart/form-data"},
		{
			name:        "application/x-www-form-urlencoded; charset",
			contentType: "application/x-www-form-urlencoded; charset",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			webServer := newTestServer(t, testServerOptions{})

			req := httptest.NewRequest(http.MethodPost, "/login", nil)
			req.Header.Set("Content-Type", tt.contentType)

			rec := httptest.NewRecorder()
			webServer.Routes().ServeHTTP(rec, req)

			assertHTMLTemplate(
				t,
				rec,
				http.StatusBadRequest,
				[]string{"<form action=\"/login\"", "Invalid content type."},
				nil,
			)
		})
	}
}

func TestPostLoginRequestBodyTooLarge(t *testing.T) {
	t.Parallel()

	webServer := newTestServer(t, testServerOptions{})

	req := httptest.NewRequest(
		http.MethodPost,
		"/login",
		strings.NewReader(strings.Repeat("a", maxLoginRequestBytes+1)),
	)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")

	rec := httptest.NewRecorder()
	webServer.Routes().ServeHTTP(rec, req)

	assertHTMLTemplate(
		t,
		rec,
		http.StatusBadRequest,
		[]string{"<form action=\"/login\"", "Request body too large."},
		nil,
	)
}

func TestPostLoginInvalidFormEncoding(t *testing.T) {
	t.Parallel()

	webServer := newTestServer(t, testServerOptions{})

	req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader("email=%zz"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")

	rec := httptest.NewRecorder()
	webServer.Routes().ServeHTTP(rec, req)

	assertHTMLTemplate(
		t,
		rec,
		http.StatusBadRequest,
		[]string{"<form action=\"/login\"", "Invalid form encoding."},
		nil,
	)
}

func TestPostLogin(t *testing.T) {
	t.Parallel()

	now := time.Now()
	sessionLifetime := 1 * time.Hour

	tests := []struct {
		name                string
		email               string
		password            string
		cookieValue         string
		dbErrorStep         string
		wantCookieValue     string
		wantCreateExpiresAt time.Time
		wantCreateUserID    string
		wantDeleteSessionID string
		wantUpdateExpiresAt time.Time
		wantStatus          int
		wantStrings         []string
	}{
		{
			name:        "unknown email",
			email:       "unknown@example.com",
			password:    "correct-password",
			wantStatus:  http.StatusOK,
			wantStrings: []string{"<form action=\"/login\"", "Unknown user or wrong password."},
		},
		{
			name:        "wrong password",
			email:       "user@example.com",
			password:    "other-password",
			wantStatus:  http.StatusOK,
			wantStrings: []string{"<form action=\"/login\"", "Unknown user or wrong password."},
		},
		{
			name:        "unknown email and wrong password",
			email:       "unknown@example.com",
			password:    "other-password",
			wantStatus:  http.StatusOK,
			wantStrings: []string{"<form action=\"/login\"", "Unknown user or wrong password."},
		},
		{
			name:        "no email",
			password:    "correct-password",
			wantStatus:  http.StatusOK,
			wantStrings: []string{"<form action=\"/login\"", "Unknown user or wrong password."},
		},
		{
			name:        "no password",
			email:       "user@example.com",
			wantStatus:  http.StatusOK,
			wantStrings: []string{"<form action=\"/login\"", "Unknown user or wrong password."},
		},
		{
			name:        "empty form",
			wantStatus:  http.StatusOK,
			wantStrings: []string{"<form action=\"/login\"", "Unknown user or wrong password."},
		},
		{
			name:                "correct email and password, no cookie",
			email:               "user@example.com",
			password:            "correct-password",
			wantCookieValue:     "created-token",
			wantCreateExpiresAt: now.Add(sessionLifetime),
			wantCreateUserID:    "user-id",
			wantStatus:          http.StatusOK,
			wantStrings:         []string{"You are logged in as user@example.com."},
		},
		{
			name:                "correct email and password, valid existing cookie",
			email:               "user@example.com",
			password:            "correct-password",
			cookieValue:         "valid-token",
			wantCookieValue:     "updated-token",
			wantUpdateExpiresAt: now.Add(sessionLifetime),
			wantStatus:          http.StatusOK,
			wantStrings:         []string{"You are logged in as user@example.com."},
		},
		{
			name:                "correct email and password, valid existing cookie that was deleted midflight",
			email:               "user@example.com",
			password:            "correct-password",
			cookieValue:         "just-deleted-token",
			wantCookieValue:     "created-token",
			wantCreateExpiresAt: now.Add(sessionLifetime),
			wantCreateUserID:    "user-id",
			wantUpdateExpiresAt: now.Add(sessionLifetime),
			wantStatus:          http.StatusOK,
			wantStrings:         []string{"You are logged in as user@example.com."},
		},
		{
			name:                "correct email and password, invalid existing cookie",
			email:               "user@example.com",
			password:            "correct-password",
			cookieValue:         "invalid-token",
			wantCookieValue:     "created-token",
			wantCreateExpiresAt: now.Add(sessionLifetime),
			wantCreateUserID:    "user-id",
			wantStatus:          http.StatusOK,
			wantStrings:         []string{"You are logged in as user@example.com."},
		},
		{
			name:                "correct email and password, cookie belongs to another user",
			email:               "user@example.com",
			password:            "correct-password",
			cookieValue:         "another-users-token",
			wantCookieValue:     "created-token",
			wantCreateExpiresAt: now.Add(sessionLifetime),
			wantCreateUserID:    "user-id",
			wantDeleteSessionID: "another-users-session-id",
			wantStatus:          http.StatusOK,
			wantStrings:         []string{"You are logged in as user@example.com."},
		},
		{
			name:        "user store error",
			email:       "user@example.com",
			password:    "correct-password",
			dbErrorStep: "userStore.Authenticate",
			wantStatus:  http.StatusInternalServerError,
			wantStrings: []string{"<form action=\"/login\"", "Internal Server Error."},
		},
		{
			name:        "authenticate session error",
			email:       "user@example.com",
			password:    "correct-password",
			cookieValue: "valid-token",
			dbErrorStep: "sessionStore.Authenticate",
			wantStatus:  http.StatusInternalServerError,
			wantStrings: []string{"<form action=\"/login\"", "Internal Server Error."},
		},
		{
			name:                "create session error",
			email:               "user@example.com",
			password:            "correct-password",
			dbErrorStep:         "sessionStore.Create",
			wantCreateExpiresAt: now.Add(sessionLifetime),
			wantCreateUserID:    "user-id",
			wantStatus:          http.StatusInternalServerError,
			wantStrings:         []string{"<form action=\"/login\"", "Internal Server Error."},
		},
		{
			name:                "correct email and password, cookie belongs to another user, delete session error",
			email:               "user@example.com",
			password:            "correct-password",
			cookieValue:         "another-users-token",
			dbErrorStep:         "sessionStore.Delete",
			wantCookieValue:     "created-token",
			wantCreateExpiresAt: now.Add(sessionLifetime),
			wantCreateUserID:    "user-id",
			wantDeleteSessionID: "another-users-session-id",
			wantStatus:          http.StatusOK,
			wantStrings:         []string{"You are logged in as user@example.com."},
		},
		{
			name:                "correct email and password, valid existing cookie, update auth times session error",
			email:               "user@example.com",
			password:            "correct-password",
			cookieValue:         "valid-token",
			dbErrorStep:         "sessionStore.UpdateAuthTimes",
			wantUpdateExpiresAt: now.Add(sessionLifetime),
			wantStatus:          http.StatusInternalServerError,
			wantStrings:         []string{"<form action=\"/login\"", "Internal Server Error."},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var createCalledWithExpiresAt time.Time
			var createCalledWithUserID string
			var deleteCalledWithSessionID string
			var updateAuthTimesCalledWithExpiresAt time.Time

			webServer := newTestServer(t, testServerOptions{
				now:             func() time.Time { return now },
				sessionLifetime: sessionLifetime,
				sessionStore: &fakeSessionStore{
					authenticate: func(ctx context.Context, token string) (session.Session, error) {
						if tt.dbErrorStep == "sessionStore.Authenticate" {
							return session.Session{}, errors.New("database error")
						}
						switch token {
						case "valid-token":
							return session.Session{ID: "old-session-id", UserID: "user-id"}, nil
						case "just-deleted-token":
							return session.Session{
								ID:     "just-deleted-session-id",
								UserID: "user-id",
							}, nil
						case "another-users-token":
							return session.Session{
								ID:     "another-users-session-id",
								UserID: "another-user-id",
							}, nil
						default:
							return session.Session{}, session.ErrInvalidSession
						}
					},
					create: func(ctx context.Context, userID string, expiresAt time.Time) (session.Session, string, error) {
						createCalledWithExpiresAt = expiresAt
						createCalledWithUserID = userID
						if tt.dbErrorStep == "sessionStore.Create" {
							return session.Session{}, "", errors.New("database error")
						}
						return session.Session{
							ID:     "new-session-id",
							UserID: userID,
						}, "created-token", nil
					},
					delete: func(ctx context.Context, sessionID string) error {
						deleteCalledWithSessionID = sessionID
						if tt.dbErrorStep == "sessionStore.Delete" {
							return errors.New("database error")
						}
						return nil
					},
					updateAuthTimes: func(ctx context.Context, sessionID string, expiresAt time.Time) (session.Session, string, error) {
						updateAuthTimesCalledWithExpiresAt = expiresAt
						if tt.dbErrorStep == "sessionStore.UpdateAuthTimes" {
							return session.Session{}, "", errors.New("database error")
						}
						if sessionID == "just-deleted-session-id" {
							return session.Session{}, "", session.ErrInvalidSession
						}
						return session.Session{
							ID:     "old-session-id",
							UserID: "user-id",
						}, "updated-token", nil
					},
				},
				userAuthenticator: &fakeUserAuthenticator{
					authenticate: func(ctx context.Context, email, password string) (user.User, error) {
						if tt.dbErrorStep == "userStore.Authenticate" {
							return user.User{}, errors.New("database error")
						}
						if email != "user@example.com" || password != "correct-password" {
							return user.User{}, user.ErrUnknownUserOrWrongPassword
						}
						return user.User{ID: "user-id", Email: "user@example.com"}, nil
					},
				},
			})

			req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(
				url.Values{
					"email":    {tt.email},
					"password": {tt.password},
				}.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
			if tt.cookieValue != "" {
				req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: tt.cookieValue})
			}

			rec := httptest.NewRecorder()

			webServer.Routes().ServeHTTP(rec, req)

			cookies := rec.Result().Cookies()
			if tt.wantCookieValue != "" {
				if len(cookies) != 1 {
					t.Fatalf("got %d cookies, want 1", len(cookies))
				}
				if cookies[0].Name != sessionCookieName {
					t.Errorf("got cookie name %q, want %q", cookies[0].Name, sessionCookieName)
				}
				if cookies[0].Value != tt.wantCookieValue {
					t.Errorf("got cookie value %q, want %q", cookies[0].Value, tt.wantCookieValue)
				}
				if cookies[0].Domain != "" {
					t.Errorf("got domain %q, want empty", cookies[0].Domain)
				}
				if !cookies[0].HttpOnly {
					t.Errorf("got HttpOnly %t, want true", cookies[0].HttpOnly)
				}
				if cookies[0].MaxAge != int(sessionLifetime.Seconds()) {
					t.Errorf(
						"got MaxAge %d, want %d",
						cookies[0].MaxAge,
						int(sessionLifetime.Seconds()),
					)
				}
				if cookies[0].Path != "/" {
					t.Errorf("got Path %q, want %q", cookies[0].Path, "/")
				}
				if cookies[0].SameSite != http.SameSiteLaxMode {
					t.Errorf("got SameSite %v, want %v", cookies[0].SameSite, http.SameSiteLaxMode)
				}
				if !cookies[0].Secure {
					t.Errorf("got Secure %t, want true", cookies[0].Secure)
				}
			} else {
				if len(cookies) != 0 {
					t.Errorf("got %d cookies, want 0", len(cookies))
				}
			}

			dontWantStrings := []string{"database error"}
			if tt.password != "" {
				dontWantStrings = append(dontWantStrings, tt.password)
			}

			assertHTMLTemplate(
				t,
				rec,
				tt.wantStatus,
				tt.wantStrings,
				dontWantStrings,
			)

			if !createCalledWithExpiresAt.Equal(tt.wantCreateExpiresAt) {
				t.Errorf(
					"got create called with expires at %v, want %v",
					createCalledWithExpiresAt,
					tt.wantCreateExpiresAt,
				)
			}
			if createCalledWithUserID != tt.wantCreateUserID {
				t.Errorf(
					"got create called with user ID %q, want %q",
					createCalledWithUserID,
					tt.wantCreateUserID,
				)
			}
			if deleteCalledWithSessionID != tt.wantDeleteSessionID {
				t.Errorf(
					"got delete called with session ID %q, want %q",
					deleteCalledWithSessionID,
					tt.wantDeleteSessionID,
				)
			}
			if !updateAuthTimesCalledWithExpiresAt.Equal(tt.wantUpdateExpiresAt) {
				t.Errorf(
					"got update auth times called with expires at %v, want %v",
					updateAuthTimesCalledWithExpiresAt,
					tt.wantUpdateExpiresAt,
				)
			}
		})
	}
}

func TestPostLoginCSRFProtection(t *testing.T) {
	t.Parallel()

	webServer := newTestServer(t, testServerOptions{
		sessionStore: &fakeSessionStore{
			create: func(ctx context.Context, userID string, expiresAt time.Time) (session.Session, string, error) {
				return session.Session{ID: "session-id", UserID: userID}, "token", nil
			},
		},
		userAuthenticator: &fakeUserAuthenticator{
			authenticate: func(ctx context.Context, email, password string) (user.User, error) {
				if email != "user@example.com" || password != "correct-password" {
					return user.User{}, user.ErrUnknownUserOrWrongPassword
				}
				return user.User{Email: "user@example.com"}, nil
			},
		},
	})

	tests := []struct {
		name         string
		secFetchSite string
		origin       string
		host         string
		wantStatus   int
	}{
		{
			name:         "same-origin",
			secFetchSite: "same-origin",
			origin:       "https://idp.example.com",
			host:         "idp.example.com",
			wantStatus:   http.StatusOK,
		},
		{
			name:         "same-site",
			secFetchSite: "same-site",
			origin:       "https://idp.example.com",
			host:         "api.example.com",
			wantStatus:   http.StatusForbidden,
		},
		{
			name:         "cross-site",
			secFetchSite: "cross-site",
			origin:       "https://other-site.com",
			host:         "idp.example.com",
			wantStatus:   http.StatusForbidden,
		},
		{
			name:         "none",
			secFetchSite: "none",
			origin:       "https://idp.example.com",
			host:         "idp.example.com",
			wantStatus:   http.StatusOK,
		},
		{
			name:         "no secfetchsite with matching origin",
			secFetchSite: "",
			origin:       "https://idp.example.com",
			host:         "idp.example.com",
			wantStatus:   http.StatusOK,
		},
		{
			name:         "no secfetchsite with non-matching origin",
			secFetchSite: "",
			origin:       "https://other-site.com",
			host:         "idp.example.com",
			wantStatus:   http.StatusForbidden,
		},
		{
			name:         "no secfetchsite and no origin",
			secFetchSite: "",
			origin:       "",
			host:         "idp.example.com",
			wantStatus:   http.StatusOK,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(
				url.Values{
					"email":    {"user@example.com"},
					"password": {"correct-password"},
				}.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
			if tt.secFetchSite != "" {
				req.Header.Set("Sec-Fetch-Site", tt.secFetchSite)
			}
			if tt.origin != "" {
				req.Header.Set("Origin", tt.origin)
			}
			req.Host = tt.host

			rec := httptest.NewRecorder()
			webServer.Routes().ServeHTTP(rec, req)

			if rec.Code != tt.wantStatus {
				t.Errorf("got code %d, want %d", rec.Code, tt.wantStatus)
			}
		})
	}
}
