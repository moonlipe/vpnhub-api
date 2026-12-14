package api

import (
	"context"
	"errors"
	"net/http"
	"net/mail"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/danielgtaylor/huma/v2"

	"github.com/moonlipe/vpnhub-api/internal/auth"
	"github.com/moonlipe/vpnhub-api/internal/store"
)

func (s *Server) registerOnboardingRoutes() {
	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "get-onboarding-config",
		Method:      http.MethodGet,
		Path:        "/api/v1/onboarding/config",
		Summary:     "Get public onboarding and organization status",
		Tags:        []string{"Onboarding"},
	}, s.handleOnboardingConfig)

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "post-onboarding-signup",
		Method:      http.MethodPost,
		Path:        "/api/v1/onboarding/signup",
		Summary:     "Initiate self-signup with email verification (requires non-empty domain whitelist)",
		Tags:        []string{"Onboarding"},
	}, s.handleOnboardingSignup)

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "post-onboarding-verify",
		Method:      http.MethodPost,
		Path:        "/api/v1/onboarding/verify",
		Summary:     "Verify SMTP email token to complete signup, invite, or email change",
		Tags:        []string{"Onboarding"},
	}, s.handleOnboardingVerify)

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "post-onboarding-resend",
		Method:      http.MethodPost,
		Path:        "/api/v1/onboarding/resend",
		Summary:     "Resend verification email for a pending registration",
		Tags:        []string{"Onboarding"},
	}, s.handleOnboardingResend)
}

type onboardingConfigOut struct {
	Body struct {
		SelfSignupEnabled bool   `json:"self_signup_enabled"`
		OrgName           string `json:"org_name"`
		OrgSubtitle       string `json:"org_subtitle"`
		BootstrapWarning  bool   `json:"bootstrap_warning"`
	}
}

func (s *Server) handleOnboardingConfig(ctx context.Context, _ *struct{}) (*onboardingConfigOut, error) {
	st, err := s.Store.GetSettings(ctx)
	if err != nil {
		return nil, huma.Error500InternalServerError("failed to load settings")
	}
	warn, err := s.Auth.BootstrapWarning(ctx)
	if err != nil {
		return nil, huma.Error500InternalServerError("failed to check bootstrap status")
	}
	out := &onboardingConfigOut{}
	out.Body.SelfSignupEnabled = len(st.AllowedEmailDomains) > 0
	out.Body.OrgName = st.OrgName
	out.Body.OrgSubtitle = st.OrgSubtitle
	out.Body.BootstrapWarning = warn
	return out, nil
}

type signupInput struct {
	Body struct {
		Username    string `json:"username" minLength:"3" maxLength:"40"`
		DisplayName string `json:"display_name,omitempty" maxLength:"80"`
		Email       string `json:"email" format:"email" maxLength:"254"`
		Password    string `json:"password" minLength:"8" maxLength:"128"`
	}
}

type messageOut struct {
	Status int `status:"-"`
	Body   struct {
		Message string `json:"message"`
	}
}

func (s *Server) handleOnboardingSignup(ctx context.Context, in *signupInput) (*messageOut, error) {
	set, err := s.Store.GetSettings(ctx)
	if err != nil {
		return nil, huma.Error500InternalServerError("failed to load settings")
	}
	if len(set.AllowedEmailDomains) == 0 {
		return nil, huma.Error403Forbidden("self-registration is disabled; contact an administrator for an invitation")
	}
	email := strings.ToLower(strings.TrimSpace(in.Body.Email))
	if !validEmailFormat(email) {
		return nil, huma.Error400BadRequest("invalid email address")
	}
	if !domainAllowed(email, set.AllowedEmailDomains) {
		return nil, huma.Error403Forbidden("email domain is not in the allowed whitelist")
	}
	username := strings.TrimSpace(in.Body.Username)
	if !validUsername(username) {
		return nil, huma.Error400BadRequest("username must contain 3-40 alphanumeric, dot, underscore, or hyphen characters")
	}
	if exists, _ := s.Store.UsernameExists(ctx, username); exists {
		return nil, huma.Error409Conflict("username already exists")
	}
	if exists, _ := s.Store.EmailExists(ctx, email); exists {
		return nil, huma.Error409Conflict("email already registered")
	}
	if s.Mailer == nil || !s.Mailer.Enabled() {
		return nil, huma.Error502BadGateway("outbound SMTP is not configured")
	}

	hash, err := auth.HashPassword(in.Body.Password)
	if err != nil {
		return nil, huma.Error500InternalServerError("failed to hash password")
	}
	rawTok, err := auth.RandomToken(24)
	if err != nil {
		return nil, huma.Error500InternalServerError("failed to generate token")
	}
	_, err = s.Store.CreatePendingRegistration(ctx, store.PendingRegistration{
		Kind:         store.PendingSignup,
		TokenHash:    auth.HashToken(rawTok),
		Email:        email,
		Username:     username,
		DisplayName:  strings.TrimSpace(in.Body.DisplayName),
		PasswordHash: hash,
		ExpiresAt:    time.Now().Add(s.EmailVerifyTTL),
	})
	if err != nil {
		return nil, huma.Error500InternalServerError("failed to save pending registration")
	}
	if err := s.Mailer.SendVerification(ctx, store.PendingSignup, email, rawTok, s.PublicURL); err != nil {
		s.Log.Error("smtp verification send failed", "err", err, "email", email)
		return nil, huma.Error502BadGateway("failed to send verification email: " + err.Error())
	}

	out := &messageOut{Status: http.StatusAccepted}
	out.Body.Message = "verification email sent"
	return out, nil
}

type verifyInput struct {
	Body struct {
		Token       string `json:"token" minLength:"8"`
		Username    string `json:"username,omitempty" maxLength:"40"`
		DisplayName string `json:"display_name,omitempty" maxLength:"80"`
		Password    string `json:"password,omitempty" maxLength:"128"`
	}
}

type verifyOut struct {
	Body struct {
		Kind string      `json:"kind"`
		User *store.User `json:"user"`
	}
}

func (s *Server) handleOnboardingVerify(ctx context.Context, in *verifyInput) (*verifyOut, error) {
	tokHash := auth.HashToken(strings.TrimSpace(in.Body.Token))
	p, err := s.Store.PendingByTokenHash(ctx, tokHash)
	if errors.Is(err, store.ErrNotFound) {
		return nil, huma.Error400BadRequest("invalid verification token")
	}
	if err != nil {
		return nil, huma.Error500InternalServerError("failed to lookup verification token")
	}
	if p.ConsumedAt != nil || time.Now().After(p.ExpiresAt) {
		return nil, huma.Error410Gone("verification token expired or already consumed")
	}

	var finalUsername, finalDisplay, finalPWHash string
	if p.Kind == store.PendingInvite {
		finalUsername = strings.TrimSpace(in.Body.Username)
		if finalUsername == "" {
			finalUsername = p.Username
		}
		if !validUsername(finalUsername) {
			return nil, huma.Error400BadRequest("valid username is required to accept invitation")
		}
		if len(in.Body.Password) < 8 {
			return nil, huma.Error400BadRequest("password must be at least 8 characters")
		}
		finalPWHash, err = auth.HashPassword(in.Body.Password)
		if err != nil {
			return nil, huma.Error500InternalServerError("failed to hash password")
		}
		finalDisplay = strings.TrimSpace(in.Body.DisplayName)
	}

	u, kind, err := s.Store.ConsumePendingVerification(ctx, tokHash, finalUsername, finalDisplay, finalPWHash)
	if errors.Is(err, store.ErrConflict) {
		return nil, huma.Error409Conflict(err.Error())
	}
	if err != nil {
		return nil, huma.Error500InternalServerError("failed to verify registration")
	}

	s.auditUser(ctx, u, store.SevInfo, "onboarding.verify."+kind, "Email verified", u.Email)
	out := &verifyOut{}
	out.Body.Kind = kind
	out.Body.User = u
	return out, nil
}

type resendInput struct {
	Body struct {
		Email string `json:"email" format:"email"`
		Kind  string `json:"kind,omitempty" enum:"signup,invite,email_change"`
	}
}

func (s *Server) handleOnboardingResend(ctx context.Context, in *resendInput) (*messageOut, error) {
	email := strings.ToLower(strings.TrimSpace(in.Body.Email))
	meta := clientMeta(ctx)
	keys := []string{"resend_ip:" + meta.ip, "resend_email:" + email}
	if s.Limiter != nil && s.Limiter.Blocked(keys...) {
		return nil, huma.Error429TooManyRequests("too many resend requests; try again later")
	}
	if s.Limiter != nil {
		s.Limiter.Fail(keys...)
	}
	kind := in.Body.Kind
	if kind == "" {
		kind = store.PendingSignup
	}
	p, err := s.Store.PendingByEmailKind(ctx, email, kind)
	if err == nil && s.Mailer != nil && s.Mailer.Enabled() {
		if rawTok, err := auth.RandomToken(24); err == nil {
			if err := s.Store.UpdatePendingToken(ctx, p.ID, auth.HashToken(rawTok), time.Now().Add(s.EmailVerifyTTL)); err == nil {
				_ = s.Mailer.SendVerification(ctx, p.Kind, p.Email, rawTok, s.PublicURL)
			}
		}
	}
	out := &messageOut{Status: http.StatusAccepted}
	out.Body.Message = "if a pending registration exists, a verification email has been sent"
	return out, nil
}

func validEmailFormat(email string) bool {
	if email == "" || len(email) > 254 {
		return false
	}
	a, err := mail.ParseAddress(email)
	return err == nil && strings.EqualFold(a.Address, email)
}

func domainAllowed(email string, allowed []string) bool {
	at := strings.LastIndexByte(email, '@')
	if at < 0 || at == len(email)-1 {
		return false
	}
	dom := strings.ToLower(email[at+1:])
	for _, a := range allowed {
		if strings.EqualFold(dom, strings.TrimSpace(a)) {
			return true
		}
	}
	return false
}

func validUsername(u string) bool {
	n := utf8.RuneCountInString(u)
	if n < 3 || n > 40 {
		return false
	}
	for _, r := range u {
		isAZ := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')
		isNum := r >= '0' && r <= '9'
		if !isAZ && !isNum && r != '.' && r != '_' && r != '-' {
			return false
		}
	}
	return true
}
