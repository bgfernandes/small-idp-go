package web

import (
	"errors"
	"fmt"
	"log/slog"
	"mime"
	"net/http"

	"github.com/bgfernandes/small-idp-go/internal/session"
	"github.com/bgfernandes/small-idp-go/internal/user"
)

type loginPageData struct {
	Action string
	Email  string
	Error  string
}

type successPageData struct {
	Email string
}

func (s *Server) writeLoginPage(w http.ResponseWriter, status int, email, errorMessage string) {
	s.writeHTMLTemplate(
		w,
		status,
		"login.html",
		loginPageData{
			Action: s.issuer.Path("login"),
			Email:  email,
			Error:  errorMessage,
		},
	)
}

func (s *Server) handleGetLogin(w http.ResponseWriter, _ *http.Request) {
	s.writeLoginPage(w, http.StatusOK, "", "")
}

const maxLoginRequestBytes = 1024 * 10 // 10KB
// draft-ietf-httpbis-rfc6265bis §4.1.3.2 says that a cookie prefixed with "__Host-" "will have
// been set with a Secure attribute, a Path attribute with a value of /, and no Domain attribute"
const sessionCookieName = "__Host-small_idp_session"

func (s *Server) getOrCreateSessionAndToken(
	r *http.Request,
	userID string,
) (session.Session, string, error) {
	expiresAt := s.now().Add(s.sessionLifetime)

	cookie, err := r.Cookie(sessionCookieName)
	if err == nil {
		existingSession, err := s.sessionStore.Authenticate(r.Context(), cookie.Value)

		switch {
		case errors.Is(err, session.ErrInvalidSession):
			// Session is invalid, fall through to create a new session
		case err != nil:
			// Database error
			return session.Session{}, "", fmt.Errorf("authenticate session: %w", err)
		case existingSession.UserID != userID:
			// Session does not match the user, delete it
			_ = s.sessionStore.Delete(r.Context(), existingSession.ID)
			// Fall through to create a new session
		default:
			// Session matches the user, update the session times and return it
			updatedSession, updatedToken, err := s.sessionStore.UpdateAuthTimes(
				r.Context(),
				existingSession.ID,
				expiresAt,
			)
			if err == nil {
				return updatedSession, updatedToken, nil
			}
			if !errors.Is(err, session.ErrInvalidSession) {
				return session.Session{}, "", fmt.Errorf("update session auth times: %w", err)
			}
			// Fall through to create a new session if the session is invalid, it means that the
			// session was deleted in between the authenticate and update auth times calls
		}
	}

	newSession, newToken, err := s.sessionStore.Create(r.Context(), userID, expiresAt)
	if err != nil {
		return session.Session{}, "", fmt.Errorf("create session: %w", err)
	}

	return newSession, newToken, nil
}

func (s *Server) handlePostLogin(w http.ResponseWriter, r *http.Request) {
	// Body type must be application/x-www-form-urlencoded
	mimeType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mimeType != "application/x-www-form-urlencoded" {
		s.writeLoginPage(w, http.StatusBadRequest, "", "Invalid content type.")
		return
	}

	// Parse body with a MaxBytesReader to limit the size of the request body
	r.Body = http.MaxBytesReader(w, r.Body, maxLoginRequestBytes)
	if err := r.ParseForm(); err != nil {
		if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
			s.writeLoginPage(w, http.StatusBadRequest, "", "Request body too large.")
			return
		}
		s.writeLoginPage(w, http.StatusBadRequest, "", "Invalid form encoding.")
		return
	}

	email := r.PostFormValue("email")
	password := r.PostFormValue("password")

	if email == "" || password == "" {
		s.writeLoginPage(w, http.StatusOK, email, "Unknown user or wrong password.")
		return
	}

	u, err := s.userAuthenticator.Authenticate(r.Context(), email, password)
	if err != nil {
		if errors.Is(err, user.ErrUnknownUserOrWrongPassword) {
			s.writeLoginPage(w, http.StatusOK, email, "Unknown user or wrong password.")
			return
		}
		s.log.Error("authenticate user", slog.Any("err", err))
		s.writeLoginPage(w, http.StatusInternalServerError, email, "Internal Server Error.")
		return
	}

	_, token, err := s.getOrCreateSessionAndToken(r, u.ID)
	if err != nil {
		s.log.Error("get or create session and token", slog.Any("err", err))
		s.writeLoginPage(w, http.StatusInternalServerError, email, "Internal Server Error.")
		return
	}

	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    token,
		Path:     "/",
		MaxAge:   int(s.sessionLifetime.Seconds()),
		SameSite: http.SameSiteLaxMode,
		Secure:   true,
		HttpOnly: true,
	})

	s.writeHTMLTemplate(
		w,
		http.StatusOK,
		"success.html",
		successPageData{Email: u.Email},
	)
}
