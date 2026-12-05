package audit

import (
	"context"
	"log/slog"
)

// Standard audit event names emitted with audit=true on the structured slog stream (§7).
const (
	EventAuthFailure               = "auth_failure"
	EventAuthStaleIdentity         = "auth_stale_identity"
	EventPortalLogin               = "portal_login"
	EventLoginProviderError        = "login_provider_error"
	EventLoginExchangeFailed       = "login_exchange_failed"
	EventLoginIDTokenInvalid       = "login_id_token_invalid" //nolint:gosec // audit event name constant, not a credential
	EventLoginNonceMismatch        = "login_nonce_mismatch"
	EventLoginUserInfoFailed       = "login_userinfo_failed"
	EventLoginGroupDenied          = "login_group_denied"
	EventLoginStepUpNotFresh       = "login_stepup_not_fresh"
	EventTokenMinted               = "token_minted"
	EventOAuthClientRegistered     = "oauth_client_registered"
	EventOAuthGrantApproved        = "oauth_grant_approved"
	EventOAuthGrantDenied          = "oauth_grant_denied"
	EventOAuthGrantRevoked         = "oauth_grant_revoked"
	EventOAuthTokenIssued          = "oauth_token_issued" //nolint:gosec // audit event name constant, not a credential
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
)

// Log emits a structured audit event tagged audit=true onto the same slog stream as access logs (§7).
func Log(ctx context.Context, logger *slog.Logger, event string, attrs ...any) {
	if logger == nil {
		logger = slog.Default()
	}
	args := make([]any, 0, len(attrs)+4)
	args = append(args, "audit", true, "event", event)
	args = append(args, attrs...)
	logger.InfoContext(ctx, "audit event", args...)
}

// Warn emits a warning-level structured audit event tagged audit=true.
func Warn(ctx context.Context, logger *slog.Logger, event string, attrs ...any) {
	if logger == nil {
		logger = slog.Default()
	}
	args := make([]any, 0, len(attrs)+4)
	args = append(args, "audit", true, "event", event)
	args = append(args, attrs...)
	logger.WarnContext(ctx, "audit event", args...)
}
