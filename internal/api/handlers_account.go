package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/moonlipe/vpnhub-api/internal/auth"
	"github.com/moonlipe/vpnhub-api/internal/store"
)

func (s *Server) registerAccountRoutes() {
	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "post-account-login",
		Method:      http.MethodPost,
		Path:        "/api/v1/account/login",
		Summary:     "Authenticate with username/email and password to open a Zone 1 account session",
		Tags:        []string{"Account"},
	}, s.handleAccountLogin)

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "post-account-logout",
		Method:      http.MethodPost,
		Path:        "/api/v1/account/logout",
		Summary:     "Revoke current Zone 1 account session",
		Tags:        []string{"Account"},
		Security:    secAccount,
	}, s.handleAccountLogout)

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "get-account-me",
		Method:      http.MethodGet,
		Path:        "/api/v1/account/me",
		Summary:     "Get current Zone 1 account details",
		Tags:        []string{"Account"},
		Security:    secAccount,
	}, s.handleAccountMe)

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "patch-account-me",
		Method:      http.MethodPatch,
		Path:        "/api/v1/account/me",
		Summary:     "Update display name or initiate SMTP-verified email change",
		Tags:        []string{"Account"},
		Security:    secAccount,
	}, s.handleAccountUpdateMe)

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "post-account-password",
		Method:      http.MethodPost,
		Path:        "/api/v1/account/password",
		Summary:     "Change account password and invalidate other account sessions",
		Tags:        []string{"Account"},
		Security:    secAccount,
	}, s.handleAccountPassword)

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "get-account-keys",
		Method:      http.MethodGet,
		Path:        "/api/v1/account/keys",
		Summary:     "List API keys belonging to the authenticated user",
		Tags:        []string{"Account"},
		Security:    secAccount,
	}, s.handleAccountListKeys)

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "post-account-keys",
		Method:      http.MethodPost,
		Path:        "/api/v1/account/keys",
		Summary:     "Create an operational API key (max 3 active per user; secret shown once)",
		Tags:        []string{"Account"},
		Security:    secAccount,
	}, s.handleAccountCreateKey)

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "delete-account-key",
		Method:      http.MethodDelete,
		Path:        "/api/v1/account/keys/{id}",
		Summary:     "Revoke an operational API key",
		Tags:        []string{"Account"},
		Security:    secAccount,
	}, s.handleAccountDeleteKey)
}

type AccountAuthHeader struct {
	Authorization string `header:"Authorization" doc:"Bearer <account_session>"`
}

type accountLoginInput struct {
	Body struct {
		Login    string `json:"login" minLength:"1"`
		Password string `json:"password" minLength:"1"`
	}
}

type accountLoginOut struct {
	Body struct {
		Token            string      `json:"token"`
		ExpiresAt        time.Time   `json:"expires_at"`
		User             *store.User `json:"user"`
		BootstrapWarning bool        `json:"bootstrap_warning"`
	}
}

func (s *Server) handleAccountLogin(ctx context.Context, in *accountLoginInput) (*accountLoginOut, error) {
	login := strings.TrimSpace(in.Body.Login)
	meta := clientMeta(ctx)
	keys := []string{"ip:" + meta.ip, "user:" + strings.ToLower(login)}
	if s.Limiter != nil && s.Limiter.Blocked(keys...) {
		return nil, huma.Error429TooManyRequests("too many failed attempts; try again later")
	}

	u, tok, exp, err := s.Auth.LoginAccount(ctx, login, in.Body.Password, meta.ip, meta.ua)
	if errors.Is(err, auth.ErrInvalidCredentials) {
		if s.Limiter != nil {
			s.Limiter.Fail(keys...)
		}
		s.auditUser(ctx, &store.User{Username: login}, store.SevWarning, "account.login.failed", "Login failed", "")
		return nil, huma.Error401Unauthorized("invalid credentials")
	}
	if err != nil {
		return nil, huma.Error500InternalServerError("login failed")
	}
	if s.Limiter != nil {
		s.Limiter.Reset(keys[1])
	}
	warn, _ := s.Auth.BootstrapWarning(ctx)
	s.auditUser(ctx, u, store.SevInfo, "account.login", "Account login", "")

	out := &accountLoginOut{}
	out.Body.Token = tok
	out.Body.ExpiresAt = exp
	out.Body.User = u
	out.Body.BootstrapWarning = warn
	return out, nil
}

func (s *Server) handleAccountLogout(ctx context.Context, h *AccountAuthHeader) (*struct{}, error) {
	ac, err := s.resolveAccount(ctx, h.Authorization, true)
	if err != nil {
		return nil, err
	}
	raw := strings.TrimSpace(strings.TrimPrefix(h.Authorization, "Bearer "))
	_ = s.Auth.LogoutAccount(ctx, raw)
	s.auditUser(ctx, ac.User, store.SevInfo, "account.logout", "Account logout", "")
	return nil, nil
}

type accountMeOut struct {
	Body struct {
		User             *store.User `json:"user"`
		BootstrapWarning bool        `json:"bootstrap_warning"`
	}
}

func (s *Server) handleAccountMe(ctx context.Context, h *AccountAuthHeader) (*accountMeOut, error) {
	ac, err := s.resolveAccount(ctx, h.Authorization, true)
	if err != nil {
		return nil, err
	}
	warn, _ := s.Auth.BootstrapWarning(ctx)
	out := &accountMeOut{}
	out.Body.User = ac.User
	out.Body.BootstrapWarning = warn
	return out, nil
}

type accountUpdateMeInput struct {
	AccountAuthHeader
	Body struct {
		DisplayName *string `json:"display_name,omitempty" maxLength:"80"`
		Email       *string `json:"email,omitempty" maxLength:"254"`
	}
}

func (s *Server) handleAccountUpdateMe(ctx context.Context, in *accountUpdateMeInput) (*messageOut, error) {
	ac, err := s.resolveAccount(ctx, in.Authorization, false)
	if err != nil {
		return nil, err
	}
	if in.Body.DisplayName != nil {
		if err := s.Store.UpdateUserDisplayName(ctx, ac.User.ID, strings.TrimSpace(*in.Body.DisplayName)); err != nil {
			return nil, huma.Error500InternalServerError("failed to update display name")
		}
	}
	msg := "account updated"
	if in.Body.Email != nil {
		newEmail := strings.ToLower(strings.TrimSpace(*in.Body.Email))
		if !strings.EqualFold(newEmail, ac.User.Email) {
			if !validEmailFormat(newEmail) {
				return nil, huma.Error400BadRequest("invalid email address")
			}
			if exists, _ := s.Store.EmailExists(ctx, newEmail); exists {
				return nil, huma.Error409Conflict("email already in use")
			}
			if s.Mailer == nil || !s.Mailer.Enabled() {
				return nil, huma.Error502BadGateway("outbound SMTP is not configured")
			}
			rawTok, err := auth.RandomToken(24)
			if err != nil {
				return nil, huma.Error500InternalServerError("failed to generate token")
			}
			uid := ac.User.ID
			_, err = s.Store.CreatePendingRegistration(ctx, store.PendingRegistration{
				Kind:         store.PendingEmailChange,
				TokenHash:    auth.HashToken(rawTok),
				Email:        newEmail,
				TargetUserID: &uid,
				ExpiresAt:    time.Now().Add(s.EmailVerifyTTL),
			})
			if err != nil {
				return nil, huma.Error500InternalServerError("failed to initiate email change")
			}
			if err := s.Mailer.SendVerification(ctx, store.PendingEmailChange, newEmail, rawTok, s.PublicURL); err != nil {
				return nil, huma.Error502BadGateway("failed to send verification email: " + err.Error())
			}
			msg = "verification email sent to confirm new address"
		}
	}
	out := &messageOut{Status: http.StatusOK}
	out.Body.Message = msg
	return out, nil
}

type accountPasswordInput struct {
	AccountAuthHeader
	Body struct {
		CurrentPassword string `json:"current_password" minLength:"1"`
		NewPassword     string `json:"new_password" minLength:"8" maxLength:"128"`
	}
}

func (s *Server) handleAccountPassword(ctx context.Context, in *accountPasswordInput) (*struct{}, error) {
	ac, err := s.resolveAccount(ctx, in.Authorization, true)
	if err != nil {
		return nil, err
	}
	if !auth.CheckPassword(ac.User.PasswordHash, in.Body.CurrentPassword) {
		return nil, huma.Error401Unauthorized("current password is incorrect")
	}
	hash, err := auth.HashPassword(in.Body.NewPassword)
	if err != nil {
		return nil, huma.Error500InternalServerError("failed to hash password")
	}
	if err := s.Store.SetPassword(ctx, ac.User.ID, hash, false); err != nil {
		return nil, huma.Error500InternalServerError("failed to update password")
	}
	_ = s.Store.DeleteUserAccountSessions(ctx, ac.User.ID, ac.SessHash)
	s.auditUser(ctx, ac.User, store.SevInfo, "account.password.change", "Password changed", "")
	return nil, nil
}

type accountKeysOut struct {
	Body struct {
		Keys []store.APIKey `json:"keys"`
	}
}

func (s *Server) handleAccountListKeys(ctx context.Context, h *AccountAuthHeader) (*accountKeysOut, error) {
	ac, err := s.resolveAccount(ctx, h.Authorization, false)
	if err != nil {
		return nil, err
	}
	keys, err := s.Store.ListUserAPIKeys(ctx, ac.User.ID)
	if err != nil {
		return nil, huma.Error500InternalServerError("failed to list API keys")
	}
	out := &accountKeysOut{}
	out.Body.Keys = keys
	return out, nil
}

type AccountStepUpHeader struct {
	AccountAuthHeader
	APIKey    string `header:"X-API-Key" doc:"Operational API key ID (required to revoke keys or create additional keys once one exists)"`
	APISecret string `header:"X-API-Secret" doc:"Operational API secret (required to revoke keys or create additional keys once one exists)"`
}

func (s *Server) resolveMatchingZone2(ctx context.Context, userID int64, keyID, secret string) (bool, error) {
	kid := strings.TrimSpace(keyID)
	sec := strings.TrimSpace(secret)
	if kid == "" && sec == "" {
		return false, nil
	}
	u, _, err := s.Auth.ResolveAPIKey(ctx, kid, sec)
	if err != nil || u.ID != userID {
		return false, huma.Error403Forbidden("valid Zone 2 API key belonging to this account is required")
	}
	return true, nil
}

type createKeyInput struct {
	AccountStepUpHeader
	Body struct {
		Name      string     `json:"name" minLength:"1" maxLength:"64"`
		ExpiresAt *time.Time `json:"expires_at,omitempty"`
	}
}

type createKeyOut struct {
	Status int `status:"-"`
	Body   struct {
		Key       *store.APIKey `json:"key"`
		APIKey    string        `json:"api_key"`
		APISecret string        `json:"api_secret"`
	}
}

func (s *Server) handleAccountCreateKey(ctx context.Context, in *createKeyInput) (*createKeyOut, error) {
	ac, err := s.resolveAccount(ctx, in.Authorization, false)
	if err != nil {
		return nil, err
	}
	hasZone2, herr := s.resolveMatchingZone2(ctx, ac.User.ID, in.APIKey, in.APISecret)
	if herr != nil {
		return nil, herr
	}
	name := strings.TrimSpace(in.Body.Name)
	if name == "" {
		return nil, huma.Error400BadRequest("key name is required")
	}
	created, err := s.Auth.CreateAPIKeyScoped(ctx, ac.User.ID, name, in.Body.ExpiresAt, hasZone2)
	if errors.Is(err, store.ErrZone2Required) {
		return nil, huma.Error403Forbidden("an active API key already exists; authenticate in Zone 2 inside the panel to create additional keys")
	}
	if errors.Is(err, store.ErrKeyLimitReached) {
		return nil, huma.Error409Conflict("maximum of 3 active API keys per user reached")
	}
	if errors.Is(err, store.ErrConflict) {
		return nil, huma.Error409Conflict(err.Error())
	}
	if err != nil {
		return nil, huma.Error500InternalServerError("failed to create API key")
	}

	s.auditUser(ctx, ac.User, store.SevInfo, "key.create", "API key created", fmt.Sprintf("%s (%s)", created.Key.Name, created.Key.KeyID))
	out := &createKeyOut{Status: http.StatusCreated}
	out.Body.Key = created.Key
	out.Body.APIKey = created.Key.KeyID
	out.Body.APISecret = created.Secret
	return out, nil
}

type deleteKeyInput struct {
	AccountStepUpHeader
	ID int64 `path:"id"`
}

func (s *Server) handleAccountDeleteKey(ctx context.Context, in *deleteKeyInput) (*struct{}, error) {
	ac, err := s.resolveAccount(ctx, in.Authorization, false)
	if err != nil {
		return nil, err
	}
	hasZone2, herr := s.resolveMatchingZone2(ctx, ac.User.ID, in.APIKey, in.APISecret)
	if herr != nil {
		return nil, herr
	}
	if !hasZone2 {
		return nil, huma.Error403Forbidden("Zone 2 API key authentication is required to revoke API keys")
	}
	err = s.Store.RevokeAPIKey(ctx, ac.User.ID, in.ID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, huma.Error404NotFound("API key not found or already revoked")
	}
	if err != nil {
		return nil, huma.Error500InternalServerError("failed to revoke API key")
	}
	s.auditUser(ctx, ac.User, store.SevWarning, "key.revoke", "API key revoked", fmt.Sprintf("key_id=%d", in.ID))
	return nil, nil
}
