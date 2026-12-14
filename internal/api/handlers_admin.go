package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/danielgtaylor/huma/v2"

	"github.com/moonlipe/vpnhub-api/internal/auth"
	"github.com/moonlipe/vpnhub-api/internal/monitor"
	"github.com/moonlipe/vpnhub-api/internal/store"
)

func (s *Server) registerAdminRoutes() {
	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "get-dashboard",
		Method:      http.MethodGet,
		Path:        "/api/v1/dashboard",
		Summary:     "Get aggregated traffic, availability, and latency dashboard metrics",
		Tags:        []string{"Dashboard & Events"},
		Security:    secOp,
	}, s.handleDashboard)

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "get-events",
		Method:      http.MethodGet,
		Path:        "/api/v1/events",
		Summary:     "Query system, Podman, and audit events within operator scope",
		Tags:        []string{"Dashboard & Events"},
		Security:    secOp,
	}, s.handleEvents)

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "get-profiles",
		Method:      http.MethodGet,
		Path:        "/api/v1/profiles",
		Summary:     "List RBAC access profiles (requires perm_settings)",
		Tags:        []string{"RBAC"},
		Security:    secOp,
	}, s.handleListProfiles)

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "post-profile",
		Method:      http.MethodPost,
		Path:        "/api/v1/profiles",
		Summary:     "Create an RBAC access profile (requires perm_settings)",
		Tags:        []string{"RBAC"},
		Security:    secOp,
	}, s.handleCreateProfile)

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "put-profile",
		Method:      http.MethodPut,
		Path:        "/api/v1/profiles/{id}",
		Summary:     "Update an RBAC access profile (requires perm_settings)",
		Tags:        []string{"RBAC"},
		Security:    secOp,
	}, s.handleUpdateProfile)

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "delete-profile",
		Method:      http.MethodDelete,
		Path:        "/api/v1/profiles/{id}",
		Summary:     "Delete an RBAC access profile (requires perm_settings)",
		Tags:        []string{"RBAC"},
		Security:    secOp,
	}, s.handleDeleteProfile)

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "get-users",
		Method:      http.MethodGet,
		Path:        "/api/v1/users",
		Summary:     "List users and their assigned profile IDs (requires perm_settings)",
		Tags:        []string{"Users"},
		Security:    secOp,
	}, s.handleListUsers)

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "post-user-invite",
		Method:      http.MethodPost,
		Path:        "/api/v1/users/invite",
		Summary:     "Invite a new user via SMTP email verification (requires perm_settings; is_admin requires superadmin)",
		Tags:        []string{"Users"},
		Security:    secOp,
	}, s.handleInviteUser)

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "get-user-invitations",
		Method:      http.MethodGet,
		Path:        "/api/v1/users/invitations",
		Summary:     "List pending user invitations (requires perm_settings)",
		Tags:        []string{"Users"},
		Security:    secOp,
	}, s.handleListInvitations)

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "delete-user-invitation",
		Method:      http.MethodDelete,
		Path:        "/api/v1/users/invitations/{id}",
		Summary:     "Cancel a pending user invitation (requires perm_settings)",
		Tags:        []string{"Users"},
		Security:    secOp,
	}, s.handleDeleteInvitation)

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "patch-user",
		Method:      http.MethodPatch,
		Path:        "/api/v1/users/{id}",
		Summary:     "Update user status, display name, superadmin flag, or profiles (requires perm_settings)",
		Tags:        []string{"Users"},
		Security:    secOp,
	}, s.handleUpdateUser)

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "delete-user",
		Method:      http.MethodDelete,
		Path:        "/api/v1/users/{id}",
		Summary:     "Delete a user account (guards last active superadmin)",
		Tags:        []string{"Users"},
		Security:    secOp,
	}, s.handleDeleteUser)

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "post-user-revoke-keys",
		Method:      http.MethodPost,
		Path:        "/api/v1/users/{id}/keys/revoke",
		Summary:     "Revoke all active API keys and account sessions for a user (requires perm_settings)",
		Tags:        []string{"Users"},
		Security:    secOp,
	}, s.handleRevokeUserKeys)

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "get-settings",
		Method:      http.MethodGet,
		Path:        "/api/v1/settings",
		Summary:     "Get global SLA, webhook, onboarding whitelist, and session policy settings",
		Tags:        []string{"Settings"},
		Security:    secOp,
	}, s.handleGetSettings)

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "put-settings",
		Method:      http.MethodPut,
		Path:        "/api/v1/settings",
		Summary:     "Update global settings (changing allowed_email_domains or session policy requires superadmin)",
		Tags:        []string{"Settings"},
		Security:    secOp,
	}, s.handlePutSettings)

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "post-settings-webhook-test",
		Method:      http.MethodPost,
		Path:        "/api/v1/settings/webhook-test",
		Summary:     "Send a test notification to a webhook URL",
		Tags:        []string{"Settings"},
		Security:    secOp,
	}, s.handleWebhookTest)

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "post-settings-smtp-test",
		Method:      http.MethodPost,
		Path:        "/api/v1/settings/smtp-test",
		Summary:     "Send a diagnostic test email using configured SMTP settings",
		Tags:        []string{"Settings"},
		Security:    secOp,
	}, s.handleSMTPTest)

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "post-sessions-revoke-all",
		Method:      http.MethodPost,
		Path:        "/api/v1/sessions/revoke-all",
		Summary:     "Revoke all active Zone 1 account sessions",
		Tags:        []string{"Settings"},
		Security:    secOp,
	}, s.handleRevokeAllSessions)
}

func (s *Server) requireSettings(ctx context.Context, h OpAuthHeaders) (*opCtx, error) {
	rc, err := s.resolveOperational(ctx, h)
	if err != nil {
		return nil, err
	}
	if !rc.Access.Settings() {
		return nil, huma.Error403Forbidden("requires global settings permission")
	}
	return rc, nil
}

func (s *Server) visibleVPNIDs(ctx context.Context, rc *opCtx) ([]int64, error) {
	vpns, err := s.Store.ListVPNs(ctx)
	if err != nil {
		return nil, err
	}
	ids := make([]int64, 0, len(vpns))
	for _, v := range vpns {
		if rc.Access.CanView(v.ID) {
			ids = append(ids, v.ID)
		}
	}
	return ids, nil
}

// ---------------------------------------------------------------- Dashboard & Events

type dashboardInput struct {
	OpAuthHeaders
	Period string `query:"period" default:"24h" enum:"1h,24h,7d"`
	VPNID  int64  `query:"vpn_id" default:"0"`
}

type dashboardOut struct {
	Body struct {
		Period  string                `json:"period"`
		Series  []store.TrafficPoint  `json:"series"`
		Summary store.TrafficSummary  `json:"summary"`
		Stats   store.EventStats      `json:"stats"`
	}
}

func (s *Server) handleDashboard(ctx context.Context, in *dashboardInput) (*dashboardOut, error) {
	rc, err := s.resolveOperational(ctx, in.OpAuthHeaders)
	if err != nil {
		return nil, err
	}
	ids, err := s.visibleVPNIDs(ctx, rc)
	if err != nil {
		return nil, huma.Error500InternalServerError("failed to resolve visible VPNs")
	}
	if in.VPNID > 0 {
		if !rc.Access.CanView(in.VPNID) {
			return nil, huma.Error404NotFound("tunnel not found")
		}
		ids = []int64{in.VPNID}
	}

	var span, bucket time.Duration
	switch in.Period {
	case "1h":
		span, bucket = time.Hour, time.Minute
	case "7d":
		span, bucket = 7*24*time.Hour, time.Hour
	default:
		in.Period, span, bucket = "24h", 24*time.Hour, 5*time.Minute
	}
	since := time.Now().Add(-span)
	series, err := s.Store.Traffic(ctx, ids, since, bucket)
	if err != nil {
		return nil, huma.Error500InternalServerError("failed to query traffic")
	}
	summary, err := s.Store.Summary(ctx, ids, since)
	if err != nil {
		return nil, huma.Error500InternalServerError("failed to query summary")
	}
	nowT := time.Now()
	dayStart := time.Date(nowT.Year(), nowT.Month(), nowT.Day(), 0, 0, 0, 0, nowT.Location())
	stats, err := s.Store.EventStats(ctx, store.EventScope{All: rc.Access.Settings(), VPNIDs: ids}, dayStart)
	if err != nil {
		return nil, huma.Error500InternalServerError("failed to query event stats")
	}
	out := &dashboardOut{}
	out.Body.Period = in.Period
	out.Body.Series = series
	out.Body.Summary = summary
	out.Body.Stats = stats
	return out, nil
}

type eventsInput struct {
	OpAuthHeaders
	Severity string `query:"severity" default:""`
	Engine   string `query:"engine" default:""`
	VPNID    int64  `query:"vpn_id" default:"0"`
	Query    string `query:"q" default:""`
	Period   string `query:"period" default:""`
	Before   int64  `query:"before" default:"0"`
	Limit    int    `query:"limit" default:"200" minimum:"1" maximum:"1000"`
}

type eventsOut struct {
	Body struct {
		Events []store.Event  `json:"events"`
		Counts map[string]int `json:"counts"`
	}
}

func (s *Server) handleEvents(ctx context.Context, in *eventsInput) (*eventsOut, error) {
	rc, err := s.resolveOperational(ctx, in.OpAuthHeaders)
	if err != nil {
		return nil, err
	}
	ids, err := s.visibleVPNIDs(ctx, rc)
	if err != nil {
		return nil, huma.Error500InternalServerError("failed to resolve visible VPNs")
	}
	var since time.Time
	switch in.Period {
	case "1h":
		since = time.Now().Add(-time.Hour)
	case "24h":
		since = time.Now().Add(-24 * time.Hour)
	case "7d":
		since = time.Now().Add(-7 * 24 * time.Hour)
	}
	f := store.EventFilter{
		Scope:    store.EventScope{All: rc.Access.Settings(), VPNIDs: ids},
		Severity: in.Severity,
		Engine:   in.Engine,
		VPNID:    in.VPNID,
		Query:    in.Query,
		Since:    since,
		Before:   in.Before,
		Limit:    in.Limit,
	}
	evs, err := s.Store.ListEvents(ctx, f)
	if err != nil {
		return nil, huma.Error500InternalServerError("failed to list events")
	}
	counts, err := s.Store.CountBySeverity(ctx, f)
	if err != nil {
		return nil, huma.Error500InternalServerError("failed to count events")
	}
	out := &eventsOut{}
	out.Body.Events = evs
	out.Body.Counts = counts
	return out, nil
}

// ---------------------------------------------------------------- Profiles

type profilePayload struct {
	Name        string      `json:"name" minLength:"1" maxLength:"60"`
	Description string      `json:"description,omitempty" maxLength:"200"`
	Perms       store.Perms `json:"perms"`
	AllVPNs     bool        `json:"all_vpns"`
	VPNIDs      []int64     `json:"vpn_ids"`
	MemberIDs   []int64     `json:"member_ids"`
}

type listProfilesOut struct {
	Body struct {
		Profiles []store.Profile `json:"profiles"`
	}
}

func (s *Server) handleListProfiles(ctx context.Context, h *OpAuthHeaders) (*listProfilesOut, error) {
	if _, err := s.requireSettings(ctx, *h); err != nil {
		return nil, err
	}
	list, err := s.Store.ListProfiles(ctx)
	if err != nil {
		return nil, huma.Error500InternalServerError("failed to list profiles")
	}
	return &listProfilesOut{Body: struct {
		Profiles []store.Profile `json:"profiles"`
	}{Profiles: list}}, nil
}

type createProfileInput struct {
	OpAuthHeaders
	Body profilePayload
}

type profileOut struct {
	Status int `status:"-"`
	Body   *store.Profile
}

func (s *Server) handleCreateProfile(ctx context.Context, in *createProfileInput) (*profileOut, error) {
	rc, err := s.requireSettings(ctx, in.OpAuthHeaders)
	if err != nil {
		return nil, err
	}
	p := &store.Profile{
		Name:        strings.TrimSpace(in.Body.Name),
		Description: strings.TrimSpace(in.Body.Description),
		Perms:       in.Body.Perms,
		AllVPNs:     in.Body.AllVPNs,
		VPNIDs:      in.Body.VPNIDs,
		MemberIDs:   in.Body.MemberIDs,
	}
	id, err := s.Store.SaveProfile(ctx, p)
	if errors.Is(err, store.ErrConflict) {
		return nil, huma.Error409Conflict(err.Error())
	}
	if err != nil {
		return nil, huma.Error500InternalServerError("failed to create profile")
	}
	saved, _ := s.Store.ProfileByID(ctx, id)
	s.audit(ctx, rc, store.SevInfo, "profile.create", nil, "Profile created", p.Name)
	return &profileOut{Status: http.StatusCreated, Body: saved}, nil
}

type updateProfileInput struct {
	OpAuthHeaders
	ID   int64 `path:"id"`
	Body profilePayload
}

func (s *Server) handleUpdateProfile(ctx context.Context, in *updateProfileInput) (*profileOut, error) {
	rc, err := s.requireSettings(ctx, in.OpAuthHeaders)
	if err != nil {
		return nil, err
	}
	p := &store.Profile{
		ID:          in.ID,
		Name:        strings.TrimSpace(in.Body.Name),
		Description: strings.TrimSpace(in.Body.Description),
		Perms:       in.Body.Perms,
		AllVPNs:     in.Body.AllVPNs,
		VPNIDs:      in.Body.VPNIDs,
		MemberIDs:   in.Body.MemberIDs,
	}
	id, err := s.Store.SaveProfile(ctx, p)
	if errors.Is(err, store.ErrNotFound) {
		return nil, huma.Error404NotFound("profile not found")
	}
	if errors.Is(err, store.ErrConflict) {
		return nil, huma.Error409Conflict(err.Error())
	}
	if err != nil {
		return nil, huma.Error500InternalServerError("failed to update profile")
	}
	saved, _ := s.Store.ProfileByID(ctx, id)
	s.audit(ctx, rc, store.SevInfo, "profile.update", nil, "Profile updated", p.Name)
	return &profileOut{Status: http.StatusOK, Body: saved}, nil
}

func (s *Server) handleDeleteProfile(ctx context.Context, in *vpnIDInput) (*struct{}, error) {
	rc, err := s.requireSettings(ctx, in.OpAuthHeaders)
	if err != nil {
		return nil, err
	}
	err = s.Store.DeleteProfile(ctx, in.ID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, huma.Error404NotFound("profile not found")
	}
	if err != nil {
		return nil, huma.Error500InternalServerError("failed to delete profile")
	}
	s.audit(ctx, rc, store.SevWarning, "profile.delete", nil, "Profile deleted", fmt.Sprintf("id=%d", in.ID))
	return nil, nil
}

// ---------------------------------------------------------------- Users & Invitations

type userWithProfiles struct {
	store.User
	ProfileIDs []int64 `json:"profile_ids"`
}

type listUsersOut struct {
	Body struct {
		Users            []userWithProfiles `json:"users"`
		BootstrapWarning bool               `json:"bootstrap_warning"`
	}
}

func (s *Server) handleListUsers(ctx context.Context, h *OpAuthHeaders) (*listUsersOut, error) {
	if _, err := s.requireSettings(ctx, *h); err != nil {
		return nil, err
	}
	us, err := s.Store.ListUsers(ctx)
	if err != nil {
		return nil, huma.Error500InternalServerError("failed to list users")
	}
	out := &listUsersOut{}
	out.Body.Users = make([]userWithProfiles, 0, len(us))
	for _, u := range us {
		pids, _ := s.Store.UserProfileIDs(ctx, u.ID)
		if pids == nil {
			pids = []int64{}
		}
		out.Body.Users = append(out.Body.Users, userWithProfiles{User: u, ProfileIDs: pids})
	}
	out.Body.BootstrapWarning, _ = s.Auth.BootstrapWarning(ctx)
	return out, nil
}

type inviteUserInput struct {
	OpAuthHeaders
	Body struct {
		Email       string  `json:"email" format:"email" maxLength:"254"`
		Username    string  `json:"username,omitempty" maxLength:"40"`
		DisplayName string  `json:"display_name,omitempty" maxLength:"80"`
		IsAdmin     bool    `json:"is_admin"`
		ProfileIDs  []int64 `json:"profile_ids,omitempty"`
	}
}

type inviteUserOut struct {
	Status int `status:"-"`
	Body   *store.PendingRegistration
}

func (s *Server) handleInviteUser(ctx context.Context, in *inviteUserInput) (*inviteUserOut, error) {
	rc, err := s.requireSettings(ctx, in.OpAuthHeaders)
	if err != nil {
		return nil, err
	}
	if in.Body.IsAdmin && !rc.Access.Admin {
		return nil, huma.Error403Forbidden("only superadmins can invite superadmin accounts")
	}
	email := strings.ToLower(strings.TrimSpace(in.Body.Email))
	if !validEmailFormat(email) {
		return nil, huma.Error400BadRequest("invalid email address")
	}
	if exists, _ := s.Store.EmailExists(ctx, email); exists {
		return nil, huma.Error409Conflict("email is already registered")
	}
	uname := strings.TrimSpace(in.Body.Username)
	if uname != "" {
		if !validUsername(uname) {
			return nil, huma.Error400BadRequest("invalid username format")
		}
		if exists, _ := s.Store.UsernameExists(ctx, uname); exists {
			return nil, huma.Error409Conflict("username already exists")
		}
	}
	if s.Mailer == nil || !s.Mailer.Enabled() {
		return nil, huma.Error502BadGateway("outbound SMTP is not configured")
	}

	rawTok, err := auth.RandomToken(24)
	if err != nil {
		return nil, huma.Error500InternalServerError("failed to generate invite token")
	}
	uid := rc.User.ID
	p, err := s.Store.CreatePendingRegistration(ctx, store.PendingRegistration{
		Kind:            store.PendingInvite,
		TokenHash:       auth.HashToken(rawTok),
		Email:           email,
		Username:        uname,
		DisplayName:     strings.TrimSpace(in.Body.DisplayName),
		IsAdmin:         in.Body.IsAdmin,
		ProfileIDs:      in.Body.ProfileIDs,
		InvitedByUserID: &uid,
		ExpiresAt:       time.Now().Add(s.EmailVerifyTTL),
	})
	if err != nil {
		return nil, huma.Error500InternalServerError("failed to create invitation")
	}
	if err := s.Mailer.SendVerification(ctx, store.PendingInvite, email, rawTok, s.PublicURL); err != nil {
		return nil, huma.Error502BadGateway("failed to send invitation email: " + err.Error())
	}
	s.audit(ctx, rc, store.SevInfo, "user.invite", nil, "User invited", fmt.Sprintf("%s (superadmin=%t)", email, in.Body.IsAdmin))
	return &inviteUserOut{Status: http.StatusCreated, Body: p}, nil
}

type listInvitationsOut struct {
	Body struct {
		Invitations []store.PendingRegistration `json:"invitations"`
	}
}

func (s *Server) handleListInvitations(ctx context.Context, h *OpAuthHeaders) (*listInvitationsOut, error) {
	if _, err := s.requireSettings(ctx, *h); err != nil {
		return nil, err
	}
	invs, err := s.Store.ListPendingInvitations(ctx)
	if err != nil {
		return nil, huma.Error500InternalServerError("failed to list invitations")
	}
	return &listInvitationsOut{Body: struct {
		Invitations []store.PendingRegistration `json:"invitations"`
	}{Invitations: invs}}, nil
}

func (s *Server) handleDeleteInvitation(ctx context.Context, in *vpnIDInput) (*struct{}, error) {
	rc, err := s.requireSettings(ctx, in.OpAuthHeaders)
	if err != nil {
		return nil, err
	}
	err = s.Store.DeletePendingInvitation(ctx, in.ID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, huma.Error404NotFound("invitation not found")
	}
	if err != nil {
		return nil, huma.Error500InternalServerError("failed to cancel invitation")
	}
	s.audit(ctx, rc, store.SevInfo, "user.invite.cancel", nil, "Invitation cancelled", fmt.Sprintf("id=%d", in.ID))
	return nil, nil
}

type updateUserInput struct {
	OpAuthHeaders
	ID   int64 `path:"id"`
	Body struct {
		DisplayName *string  `json:"display_name,omitempty" maxLength:"80"`
		IsAdmin     *bool    `json:"is_admin,omitempty"`
		Disabled    *bool    `json:"disabled,omitempty"`
		ProfileIDs  *[]int64 `json:"profile_ids,omitempty"`
	}
}

func (s *Server) handleUpdateUser(ctx context.Context, in *updateUserInput) (*struct{}, error) {
	rc, err := s.requireSettings(ctx, in.OpAuthHeaders)
	if err != nil {
		return nil, err
	}
	u, err := s.Store.UserByID(ctx, in.ID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, huma.Error404NotFound("user not found")
	}
	if err != nil {
		return nil, huma.Error500InternalServerError("failed to load user")
	}
	if u.IsAdmin && !rc.Access.Admin {
		return nil, huma.Error403Forbidden("only superadmins can modify superadmin accounts")
	}

	isAdmin, disabled, dname := u.IsAdmin, u.Disabled, u.DisplayName
	if in.Body.IsAdmin != nil {
		if *in.Body.IsAdmin != u.IsAdmin && !rc.Access.Admin {
			return nil, huma.Error403Forbidden("only superadmins can grant or revoke superadmin role")
		}
		isAdmin = *in.Body.IsAdmin
	}
	if in.Body.Disabled != nil {
		disabled = *in.Body.Disabled
	}
	if in.Body.DisplayName != nil {
		dname = strings.TrimSpace(*in.Body.DisplayName)
	}

	if u.ID == rc.User.ID && (disabled || (u.IsAdmin && !isAdmin)) {
		return nil, huma.Error409Conflict("cannot disable or demote your own account")
	}
	if u.IsAdmin && !u.Disabled && (!isAdmin || disabled) {
		n, err := s.Store.CountActiveAdmins(ctx)
		if err != nil {
			return nil, huma.Error500InternalServerError("failed to count active superadmins")
		}
		if n <= 1 {
			return nil, huma.Error409Conflict("cannot remove the last active superadmin")
		}
	}

	if err := s.Store.SetUserFlags(ctx, u.ID, dname, isAdmin, disabled); err != nil {
		return nil, huma.Error500InternalServerError("failed to update user")
	}
	if in.Body.ProfileIDs != nil {
		if err := s.Store.SetUserProfiles(ctx, u.ID, *in.Body.ProfileIDs); err != nil {
			return nil, huma.Error500InternalServerError("failed to update user profiles")
		}
	}
	if disabled || (u.IsAdmin && !isAdmin) {
		_ = s.Store.DeleteUserAccountSessions(ctx, u.ID, "")
	}
	s.audit(ctx, rc, store.SevInfo, "user.update", nil, "User updated", fmt.Sprintf("%s (admin=%t disabled=%t)", u.Username, isAdmin, disabled))
	return nil, nil
}

func (s *Server) handleDeleteUser(ctx context.Context, in *vpnIDInput) (*struct{}, error) {
	rc, err := s.requireSettings(ctx, in.OpAuthHeaders)
	if err != nil {
		return nil, err
	}
	u, err := s.Store.UserByID(ctx, in.ID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, huma.Error404NotFound("user not found")
	}
	if err != nil {
		return nil, huma.Error500InternalServerError("failed to load user")
	}
	if u.ID == rc.User.ID {
		return nil, huma.Error409Conflict("cannot delete your own account")
	}
	if u.IsAdmin && !rc.Access.Admin {
		return nil, huma.Error403Forbidden("only superadmins can delete superadmin accounts")
	}
	if u.IsAdmin && !u.Disabled {
		n, err := s.Store.CountActiveAdmins(ctx)
		if err != nil {
			return nil, huma.Error500InternalServerError("failed to count active superadmins")
		}
		if n <= 1 {
			return nil, huma.Error409Conflict("cannot delete the last active superadmin")
		}
		if u.IsBootstrap {
			verifiedAdmins, err := s.Store.CountVerifiedNonBootstrapAdmins(ctx)
			if err != nil {
				return nil, huma.Error500InternalServerError("failed to verify replacement superadmin")
			}
			if verifiedAdmins < 1 {
				return nil, huma.Error409Conflict("create and verify another superadmin before removing the bootstrap account")
			}
		}
	}

	if err := s.Store.DeleteUser(ctx, u.ID); err != nil {
		return nil, huma.Error500InternalServerError("failed to delete user")
	}
	s.audit(ctx, rc, store.SevWarning, "user.delete", nil, "User deleted", u.Username)
	return nil, nil
}

type revokeKeysOut struct {
	Body struct {
		RevokedKeys int64 `json:"revoked_keys"`
	}
}

func (s *Server) handleRevokeUserKeys(ctx context.Context, in *vpnIDInput) (*revokeKeysOut, error) {
	rc, err := s.requireSettings(ctx, in.OpAuthHeaders)
	if err != nil {
		return nil, err
	}
	u, err := s.Store.UserByID(ctx, in.ID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, huma.Error404NotFound("user not found")
	}
	if err != nil {
		return nil, huma.Error500InternalServerError("failed to load user")
	}
	if u.IsAdmin && !rc.Access.Admin {
		return nil, huma.Error403Forbidden("only superadmins can revoke superadmin keys")
	}
	n, err := s.Store.RevokeAllUserAPIKeys(ctx, u.ID)
	if err != nil {
		return nil, huma.Error500InternalServerError("failed to revoke API keys")
	}
	_ = s.Store.DeleteUserAccountSessions(ctx, u.ID, "")
	s.audit(ctx, rc, store.SevWarning, "user.keys.revoke", nil, "All user keys and sessions revoked", fmt.Sprintf("%s (%d keys)", u.Username, n))
	return &revokeKeysOut{Body: struct {
		RevokedKeys int64 `json:"revoked_keys"`
	}{RevokedKeys: n}}, nil
}

// ---------------------------------------------------------------- Settings & Diagnostics

type settingsOut struct {
	Body store.Settings
}

func (s *Server) handleGetSettings(ctx context.Context, h *OpAuthHeaders) (*settingsOut, error) {
	if _, err := s.requireSettings(ctx, *h); err != nil {
		return nil, err
	}
	set, err := s.Store.GetSettings(ctx)
	if err != nil {
		return nil, huma.Error500InternalServerError("failed to load settings")
	}
	return &settingsOut{Body: set}, nil
}

func validWebhook(raw string) (string, string) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", ""
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || len(raw) > 500 {
		return "", "webhook_url must be a valid http(s) URL"
	}
	return raw, ""
}

func normalizeDomainList(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, d := range in {
		d = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(d), "@"))
		if d == "" {
			continue
		}
		if _, ok := seen[d]; ok {
			continue
		}
		seen[d] = struct{}{}
		out = append(out, d)
	}
	return out
}

func slicesEqualCI(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !strings.EqualFold(a[i], b[i]) {
			return false
		}
	}
	return true
}

type putSettingsInput struct {
	OpAuthHeaders
	Body store.Settings
}

func (s *Server) handlePutSettings(ctx context.Context, in *putSettingsInput) (*settingsOut, error) {
	rc, err := s.requireSettings(ctx, in.OpAuthHeaders)
	if err != nil {
		return nil, err
	}
	cur, err := s.Store.GetSettings(ctx)
	if err != nil {
		return nil, huma.Error500InternalServerError("failed to load current settings")
	}

	st := in.Body
	st.OrgName = strings.TrimSpace(st.OrgName)
	st.OrgSubtitle = strings.TrimSpace(st.OrgSubtitle)
	st.AllowedEmailDomains = normalizeDomainList(st.AllowedEmailDomains)

	if st.OrgName == "" || utf8.RuneCountInString(st.OrgName) > 40 {
		return nil, huma.Error400BadRequest("org_name must be between 1 and 40 characters")
	}
	if utf8.RuneCountInString(st.OrgSubtitle) > 40 {
		return nil, huma.Error400BadRequest("org_subtitle must be at most 40 characters")
	}
	if st.SLALatencyMs < 1 || st.SLALatencyMs > 10000 {
		return nil, huma.Error400BadRequest("sla_latency_ms must be between 1 and 10000")
	}
	if st.SLALossPct < 0 || st.SLALossPct > 100 {
		return nil, huma.Error400BadRequest("sla_loss_pct must be between 0 and 100")
	}
	if st.HandshakeMaxSec < 30 || st.HandshakeMaxSec > 86400 {
		return nil, huma.Error400BadRequest("handshake_max_s must be between 30 and 86400")
	}
	if st.AutoRestartAfter < 1 || st.AutoRestartAfter > 1440 {
		return nil, huma.Error400BadRequest("auto_restart_min must be between 1 and 1440")
	}
	if st.AccountSessionTTLHours < 1 || st.AccountSessionTTLHours > 8760 {
		return nil, huma.Error400BadRequest("account_session_ttl_hours must be between 1 and 8760")
	}

	// Superadmin-only guardrails for onboarding whitelist and session policy.
	if !rc.Access.Admin {
		if !slicesEqualCI(st.AllowedEmailDomains, cur.AllowedEmailDomains) {
			return nil, huma.Error403Forbidden("only superadmins can modify allowed_email_domains")
		}
		if st.AccountSessionTTLHours != cur.AccountSessionTTLHours || st.AccountSessionSliding != cur.AccountSessionSliding {
			return nil, huma.Error403Forbidden("only superadmins can modify account session policy")
		}
	}

	hook, msg := validWebhook(st.WebhookURL)
	if msg != "" {
		return nil, huma.Error400BadRequest(msg)
	}
	st.WebhookURL = hook

	if err := s.Store.SaveSettings(ctx, st); err != nil {
		return nil, huma.Error500InternalServerError("failed to save settings")
	}
	s.audit(ctx, rc, store.SevInfo, "settings.update", nil, "Global settings updated",
		fmt.Sprintf("SLA %d ms / %.1f%%; whitelist=%d domains", st.SLALatencyMs, st.SLALossPct, len(st.AllowedEmailDomains)))
	return &settingsOut{Body: st}, nil
}

type webhookTestInput struct {
	OpAuthHeaders
	Body struct {
		URL string `json:"url"`
	}
}

func (s *Server) handleWebhookTest(ctx context.Context, in *webhookTestInput) (*struct{}, error) {
	rc, err := s.requireSettings(ctx, in.OpAuthHeaders)
	if err != nil {
		return nil, err
	}
	hook, msg := validWebhook(in.Body.URL)
	if msg != "" || hook == "" {
		return nil, huma.Error400BadRequest("valid http(s) URL required")
	}
	cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if err := s.Monitor.Notifier().Post(cctx, hook, monitor.Notification{
		Text:     "VPN Hub webhook test (" + rc.User.Username + ")",
		Severity: store.SevInfo,
	}); err != nil {
		return nil, huma.Error502BadGateway("webhook delivery failed: " + err.Error())
	}
	return nil, nil
}

type smtpTestInput struct {
	OpAuthHeaders
	Body struct {
		To string `json:"to" format:"email"`
	}
}

func (s *Server) handleSMTPTest(ctx context.Context, in *smtpTestInput) (*struct{}, error) {
	rc, err := s.requireSettings(ctx, in.OpAuthHeaders)
	if err != nil {
		return nil, err
	}
	to := strings.TrimSpace(in.Body.To)
	if !validEmailFormat(to) {
		return nil, huma.Error400BadRequest("valid recipient email required")
	}
	if s.Mailer == nil || !s.Mailer.Enabled() {
		return nil, huma.Error502BadGateway("outbound SMTP is not configured")
	}
	cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if err := s.Mailer.Send(cctx, to, "VPN Hub SMTP Test", "Diagnostic test email triggered by "+rc.User.Username); err != nil {
		return nil, huma.Error502BadGateway("SMTP delivery failed: " + err.Error())
	}
	s.audit(ctx, rc, store.SevInfo, "settings.smtp_test", nil, "SMTP test email sent", to)
	return nil, nil
}

type revokeAllOut struct {
	Body struct {
		Revoked int64 `json:"revoked"`
	}
}

func (s *Server) handleRevokeAllSessions(ctx context.Context, h *OpAuthHeaders) (*revokeAllOut, error) {
	rc, err := s.requireSettings(ctx, *h)
	if err != nil {
		return nil, err
	}
	n, err := s.Store.DeleteAllAccountSessions(ctx, "")
	if err != nil {
		return nil, huma.Error500InternalServerError("failed to revoke sessions")
	}
	s.audit(ctx, rc, store.SevWarning, "sessions.revoke_all", nil, "All account sessions revoked", fmt.Sprintf("%d sessions", n))
	return &revokeAllOut{Body: struct {
		Revoked int64 `json:"revoked"`
	}{Revoked: n}}, nil
}
