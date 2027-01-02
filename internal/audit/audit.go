package audit

import (
	"context"
	"log/slog"
	"sync/atomic"
)

// Standard audit event names emitted with audit=true on the structured slog stream
// (docs/OBSERVABILITY.md §3).
const (
	EventAuthFailure               = "auth_failure"
	EventAuthStaleIdentity         = "auth_stale_identity"
	EventAuthOriginDenied          = "auth_origin_denied"
	EventPortalLogin               = "portal_login"
	EventUserProvisioned           = "user_provisioned"
	EventLoginProviderError        = "login_provider_error"
	EventLoginExchangeFailed       = "login_exchange_failed"
	EventLoginIDTokenInvalid       = "login_id_token_invalid" //nolint:gosec // audit event name constant, not a credential
	EventLoginNonceMismatch        = "login_nonce_mismatch"
	EventLoginUserInfoFailed       = "login_userinfo_failed"
	EventLoginGroupDenied          = "login_group_denied"
	EventLoginStepUpNotFresh       = "login_stepup_not_fresh"
	EventLoginNoRefreshToken       = "login_no_refresh_token"
	EventTokenMinted               = "token_minted"
	EventOAuthClientRegistered     = "oauth_client_registered"
	EventOAuthGrantApproved        = "oauth_grant_approved"
	EventOAuthGrantDenied          = "oauth_grant_denied"
	EventOAuthGrantRevoked         = "oauth_grant_revoked"
	EventOAuthTokenIssued          = "oauth_token_issued" //nolint:gosec // audit event name constant, not a credential
	EventOAuthTokenFailed          = "oauth_token_failed" //nolint:gosec // audit event name constant, not a credential
	EventOAuthCodeReplay           = "oauth_code_replay"
	EventOAuthRefreshReuse         = "oauth_refresh_reuse"
	EventTokenRevoked              = "token_revoked"
	EventVaultCreated              = "vault_created"
	EventVaultDeleted              = "vault_deleted"
	EventRevalidationSuccess       = "revalidation_success"
	EventRevalidationInvalidGrant  = "revalidation_invalid_grant"
	EventRevalidationGroupRemoved  = "revalidation_group_removed"
	EventRevalidationError         = "revalidation_error"
	EventRevalidationUserInfoError = "revalidation_userinfo_error"
	EventReconcileCompleted        = "reconcile_completed"
	EventAdminUserDisable          = "admin_user_disable"
	EventAdminUserEnable           = "admin_user_enable"
	EventAdminUserDelete           = "admin_user_delete"
	EventUserPurged                = "user_purged"
	EventAdminQuotaSet             = "admin_quota_set"
	EventAdminTokenRevoke          = "admin_token_revoke" //nolint:gosec // audit event name constant, not a credential
	EventAdminReconcile            = "admin_reconcile"
	EventAdminBackup               = "admin_backup"
	EventAdminRotateKey            = "admin_rotate_key"
	EventAdminMigrateUp            = "admin_migrate_up"
	EventAutoMigrateUp             = "auto_migrate_up"
	EventAdminRestore              = "admin_restore"
	EventAdminCommandFailed        = "admin_command_failed"
)

// OtherEvent is the metric label used for event names not declared above.
const OtherEvent = "other"

// Events lists every declared audit event name. It bounds the event label of
// davd_audit_events_total and is checked against docs/OBSERVABILITY.md by tests.
var Events = []string{
	EventAuthFailure, EventAuthStaleIdentity, EventAuthOriginDenied, EventPortalLogin, EventUserProvisioned,
	EventLoginProviderError, EventLoginExchangeFailed, EventLoginIDTokenInvalid,
	EventLoginNonceMismatch, EventLoginUserInfoFailed, EventLoginGroupDenied,
	EventLoginStepUpNotFresh, EventLoginNoRefreshToken, EventTokenMinted, EventOAuthClientRegistered,
	EventOAuthGrantApproved, EventOAuthGrantDenied, EventOAuthGrantRevoked,
	EventOAuthTokenIssued, EventOAuthTokenFailed, EventOAuthCodeReplay, EventOAuthRefreshReuse,
	EventTokenRevoked, EventVaultCreated, EventVaultDeleted, EventRevalidationSuccess,
	EventRevalidationInvalidGrant, EventRevalidationGroupRemoved, EventRevalidationError,
	EventRevalidationUserInfoError, EventReconcileCompleted, EventAdminUserDisable,
	EventAdminUserEnable, EventAdminUserDelete, EventUserPurged, EventAdminQuotaSet,
	EventAdminTokenRevoke, EventAdminReconcile, EventAdminBackup, EventAdminRotateKey,
	EventAdminMigrateUp, EventAutoMigrateUp, EventAdminRestore, EventAdminCommandFailed,
}

var known = func() map[string]bool {
	m := make(map[string]bool, len(Events))
	for _, e := range Events {
		m[e] = true
	}
	return m
}()

// MetricLabel returns event if it is a declared audit event, or OtherEvent.
func MetricLabel(event string) string {
	if known[event] {
		return event
	}
	return OtherEvent
}

var counter atomic.Pointer[func(event string)]

// SetCounter registers fn to observe the event name of every emitted audit record
// (davd_audit_events_total). Passing nil removes the observer.
func SetCounter(fn func(event string)) {
	if fn == nil {
		counter.Store(nil)
		return
	}
	counter.Store(&fn)
}

// Log emits a structured audit event tagged audit=true onto the same slog stream as access logs.
func Log(ctx context.Context, logger *slog.Logger, event string, attrs ...any) {
	Emit(ctx, logger, slog.LevelInfo, event, attrs...)
}

// Warn emits a warning-level structured audit event tagged audit=true.
func Warn(ctx context.Context, logger *slog.Logger, event string, attrs ...any) {
	Emit(ctx, logger, slog.LevelWarn, event, attrs...)
}

// Emit emits an audit event at level and notifies the registered counter.
func Emit(ctx context.Context, logger *slog.Logger, level slog.Level, event string, attrs ...any) {
	if logger == nil {
		logger = slog.Default()
	}
	args := make([]any, 0, len(attrs)+4)
	args = append(args, "audit", true, "event", event)
	args = append(args, attrs...)
	logger.Log(ctx, level, "audit event", args...)
	if fn := counter.Load(); fn != nil {
		(*fn)(event)
	}
}
