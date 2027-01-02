package main

import (
	"context"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/abraham/davd/internal/audit"
	"github.com/abraham/davd/internal/auth"
	"github.com/abraham/davd/internal/buildinfo"
	"github.com/abraham/davd/internal/config"
	"github.com/abraham/davd/internal/storage"
	"github.com/abraham/davd/internal/store"
)

func runAdmin(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	// Allow --config before the admin subcommand (e.g. "davd admin --config foo.yaml users list")
	// or after it (e.g. "davd admin users list --config foo.yaml").
	fs := flag.NewFlagSet("davd admin", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", config.DefaultConfigPath, "path to YAML configuration file")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	rest := fs.Args()
	if len(rest) == 0 {
		printAdminUsage(stderr)
		return 2
	}

	ctx, _ = withAdminRun(ctx, stderr)
	errOut := &lastLineWriter{w: stderr}
	code := dispatchAdmin(ctx, *configPath, rest, stdout, errOut)
	if code == 1 {
		if command := mutatingAdminCommand(rest); command != "" {
			emitAdminCommandFailed(ctx, stderr, command, errOut.last)
		}
	}
	return code
}

func dispatchAdmin(ctx context.Context, configPath string, rest []string, stdout, stderr io.Writer) int {
	switch rest[0] {
	case "users":
		return runAdminUsers(ctx, configPath, rest[1:], stdout, stderr)
	case "tokens":
		return runAdminTokens(ctx, configPath, rest[1:], stdout, stderr)
	case "quota":
		return runAdminQuota(ctx, configPath, rest[1:], stdout, stderr)
	case "reconcile":
		return runAdminReconcile(ctx, configPath, rest[1:], stdout, stderr)
	case "backup":
		return runAdminBackup(ctx, configPath, rest[1:], stdout, stderr)
	case "restore":
		return runAdminRestore(ctx, configPath, rest[1:], stdout, stderr)
	case "migrate":
		return runAdminMigrate(ctx, configPath, rest[1:], stdout, stderr)
	case "rotate-key":
		return runAdminRotateKey(ctx, configPath, rest[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "unknown admin command %q\n", rest[0])
		printAdminUsage(stderr)
		return 2
	}
}

func printAdminUsage(w io.Writer) {
	fmt.Fprintln(w, "usage: davd admin [--config PATH] <users|tokens|quota|reconcile|backup|restore|migrate|rotate-key> ...")
	fmt.Fprintln(w, "  users list|show <user-id>|disable <user-id>|enable <user-id>|delete <user-id>")
	fmt.Fprintln(w, "  tokens list [--user <user-id>]|revoke <key-id>|revoke-grant <grant-id>")
	fmt.Fprintln(w, "  quota set <user-id> <size|default>")
	fmt.Fprintln(w, "  reconcile")
	fmt.Fprintln(w, "  backup <dest-dir>")
	fmt.Fprintln(w, "  restore [--keep-existing-key] <backup-dir>")
	fmt.Fprintln(w, "  migrate status [--check]|up")
	fmt.Fprintln(w, "  rotate-key [--keep-previous | --drop-previous [--force]]")
}

func openAdminStore(ctx context.Context, configPath string) (*config.Config, *store.SQLiteStore, error) {
	cfg, err := loadAdminConfig(ctx, configPath)
	if err != nil {
		return nil, nil, err
	}
	db, err := store.OpenSQLite(ctx, filepath.Join(cfg.DataDir, "davd.db"), store.WithOpenMode(store.OpenModeStrict))
	if err != nil {
		return nil, nil, err
	}
	return cfg, db, nil
}

func closeAdminStore(db *store.SQLiteStore, stderr io.Writer, exitCode *int) {
	if err := db.Close(); err != nil {
		fmt.Fprintf(stderr, "close sqlite store: %v\n", err)
		if *exitCode == 0 {
			*exitCode = 1
		}
	}
}

func runAdminUsers(ctx context.Context, defaultCfg string, args []string, stdout, stderr io.Writer) (code int) {
	if len(args) == 0 {
		printAdminUsage(stderr)
		return 2
	}
	action := args[0]
	fs := flag.NewFlagSet("davd admin users "+action, flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", defaultCfg, "path to YAML configuration file")
	if err := fs.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	pos := fs.Args()

	_, db, err := openAdminStore(ctx, *configPath)
	if err != nil {
		fmt.Fprintf(stderr, "admin users: %v\n", err)
		return 1
	}
	defer closeAdminStore(db, stderr, &code)

	auditLog := adminLogger(ctx, stderr)

	switch action {
	case "list":
		if len(pos) != 0 {
			fmt.Fprintln(stderr, "usage: davd admin users list")
			return 2
		}
		users, err := db.ListUsers(ctx)
		if err != nil {
			fmt.Fprintf(stderr, "list users: %v\n", err)
			return 1
		}
		tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "ID\tEMAIL\tDISPLAY_NAME\tDISABLED\tUSED_BYTES\tLAST_SEEN")
		for _, u := range users {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%t\t%d\t%s\n",
				u.ID, u.Email, u.DisplayName, u.Disabled, u.UsedBytes, u.LastSeenAt.UTC().Format(time.RFC3339))
		}
		if err := tw.Flush(); err != nil {
			fmt.Fprintf(stderr, "write output: %v\n", err)
			return 1
		}
		return 0

	case "show":
		if len(pos) != 1 {
			fmt.Fprintln(stderr, "usage: davd admin users show <user-id>")
			return 2
		}
		u, err := db.GetUser(ctx, pos[0])
		if err != nil {
			fmt.Fprintf(stderr, "show user: %v\n", err)
			return 1
		}
		quotaStr := "default"
		if u.QuotaBytes != nil {
			quotaStr = fmt.Sprintf("%d", *u.QuotaBytes)
		}
		valStr := "never"
		if u.IdentityValidatedAt != nil {
			valStr = u.IdentityValidatedAt.UTC().Format(time.RFC3339)
		}
		fmt.Fprintf(stdout, "id: %s\nissuer: %s\nsubject: %s\ndisplay_name: %s\nemail: %s\ndisabled: %t\nquota_bytes: %s\nused_bytes: %d\ngroups: %s\nidentity_validated_at: %s\ncreated_at: %s\nlast_seen_at: %s\n",
			u.ID, u.Issuer, u.Subject, u.DisplayName, u.Email, u.Disabled, quotaStr, u.UsedBytes,
			strings.Join(u.GroupsSnapshot, ","), valStr,
			u.CreatedAt.UTC().Format(time.RFC3339), u.LastSeenAt.UTC().Format(time.RFC3339))
		if u.DeletedAt != nil {
			fmt.Fprintf(stdout, "deleted_at: %s\npurge_after: %s\n",
				u.DeletedAt.UTC().Format(time.RFC3339),
				u.DeletedAt.Add(storage.DeletedUserRetention).UTC().Format(time.RFC3339))
		}
		return 0

	case "disable", "enable":
		if len(pos) != 1 {
			fmt.Fprintf(stderr, "usage: davd admin users %s <user-id>\n", action)
			return 2
		}
		disable := action == "disable"
		if err := db.SetUserDisabled(ctx, pos[0], disable); err != nil {
			fmt.Fprintf(stderr, "%s user: %v\n", action, err)
			return 1
		}
		event := audit.EventAdminUserEnable
		if disable {
			event = audit.EventAdminUserDisable
		}
		audit.Log(ctx, auditLog, event, "user_id", pos[0])
		fmt.Fprintf(stdout, "user %s %sd\n", pos[0], action)
		return 0

	case "delete":
		if len(pos) != 1 {
			fmt.Fprintln(stderr, "usage: davd admin users delete <user-id>")
			return 2
		}
		now := time.Now().UTC()
		if err := db.MarkUserDeleted(ctx, pos[0], now); err != nil {
			fmt.Fprintf(stderr, "delete user: %v\n", err)
			return 1
		}
		audit.Log(ctx, auditLog, audit.EventAdminUserDelete,
			"user_id", pos[0],
			"purge_after", now.Add(storage.DeletedUserRetention).Format(time.RFC3339),
		)
		fmt.Fprintf(stdout, "user %s marked for deletion (will be purged after 30 days; run 'users enable %s' to restore)\n", pos[0], pos[0])
		return 0

	default:
		fmt.Fprintf(stderr, "unknown users subcommand %q\n", action)
		printAdminUsage(stderr)
		return 2
	}
}

func runAdminTokens(ctx context.Context, defaultCfg string, args []string, stdout, stderr io.Writer) (code int) {
	if len(args) == 0 {
		printAdminUsage(stderr)
		return 2
	}
	action := args[0]
	fs := flag.NewFlagSet("davd admin tokens "+action, flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", defaultCfg, "path to YAML configuration file")
	userFilter := fs.String("user", "", "filter tokens by user ID")
	if err := fs.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	pos := fs.Args()

	_, db, err := openAdminStore(ctx, *configPath)
	if err != nil {
		fmt.Fprintf(stderr, "admin tokens: %v\n", err)
		return 1
	}
	defer closeAdminStore(db, stderr, &code)

	auditLog := adminLogger(ctx, stderr)

	switch action {
	case "list":
		if len(pos) != 0 {
			fmt.Fprintln(stderr, "usage: davd admin tokens list [--user <user-id>]")
			return 2
		}
		var tokens []*store.AppToken
		if *userFilter != "" {
			tokens, err = db.ListUserAppTokens(ctx, *userFilter)
		} else {
			tokens, err = db.ListAppTokens(ctx)
		}
		if err != nil {
			fmt.Fprintf(stderr, "list tokens: %v\n", err)
			return 1
		}

		tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "KEY_ID\tKIND\tGRANT_ID\tUSER_ID\tNAME\tREAD_ONLY\tPATH_PREFIX\tEXPIRES\tREVOKED\tORIGINS")
		for _, tok := range tokens {
			revStr := ""
			if tok.RevokedAt != nil {
				revStr = tok.RevokedAt.UTC().Format(time.RFC3339)
			}
			grantStr := tok.GrantID
			if grantStr == "" {
				grantStr = "-"
			}
			originsStr := strings.Join(tok.AllowedOrigins, ",")
			if originsStr == "" {
				originsStr = "-"
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%t\t%s\t%s\t%s\t%s\n",
				tok.KeyID, tok.Kind, grantStr, tok.UserID, tok.Name, tok.ReadOnly, tok.PathPrefix,
				tok.ExpiresAt.UTC().Format(time.RFC3339), revStr, originsStr)
		}
		if err := tw.Flush(); err != nil {
			fmt.Fprintf(stderr, "write output: %v\n", err)
			return 1
		}
		return 0

	case "revoke":
		if len(pos) != 1 {
			fmt.Fprintln(stderr, "usage: davd admin tokens revoke <key-id>")
			return 2
		}
		if err := db.RevokeAppToken(ctx, pos[0], time.Now().UTC()); err != nil {
			fmt.Fprintf(stderr, "revoke token: %v\n", err)
			return 1
		}
		audit.Log(ctx, auditLog, audit.EventAdminTokenRevoke, "key_id", pos[0])
		fmt.Fprintf(stdout, "token %s revoked\n", pos[0])
		return 0

	case "revoke-grant":
		if len(pos) != 1 || pos[0] == "" {
			fmt.Fprintln(stderr, "usage: davd admin tokens revoke-grant <grant-id>")
			return 2
		}
		grantID := pos[0]
		all, err := db.ListAppTokens(ctx)
		if err != nil {
			fmt.Fprintf(stderr, "revoke grant: %v\n", err)
			return 1
		}
		idx := slices.IndexFunc(all, func(t *store.AppToken) bool { return t.GrantID == grantID })
		if idx < 0 {
			fmt.Fprintf(stderr, "revoke grant: grant %s not found\n", grantID)
			return 1
		}
		owner := all[idx]
		revoked, err := db.RevokeOAuthGrant(ctx, grantID, time.Now().UTC())
		if err != nil {
			fmt.Fprintf(stderr, "revoke grant: %v\n", err)
			return 1
		}
		audit.Log(ctx, auditLog, audit.EventOAuthGrantRevoked,
			"user_id", owner.UserID,
			"client_id", owner.ClientID,
			"grant_id", grantID,
			"via", "admin_cli",
			"tokens_revoked", len(revoked),
		)
		fmt.Fprintf(stdout, "grant %s revoked (%d tokens)\n", grantID, len(revoked))
		return 0

	default:
		fmt.Fprintf(stderr, "unknown tokens subcommand %q\n", action)
		printAdminUsage(stderr)
		return 2
	}
}

func runAdminRotateKey(ctx context.Context, defaultCfg string, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("davd admin rotate-key", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", defaultCfg, "path to YAML configuration file")
	keepPrevious := fs.Bool("keep-previous", false, "routine rotation: retain the current key as "+auth.PreviousMasterKeyFilename+" so existing credentials keep working until re-keyed")
	dropPrevious := fs.Bool("drop-previous", false, "finish a routine rotation: delete "+auth.PreviousMasterKeyFilename+" without generating a new key")
	force := fs.Bool("force", false, "with --drop-previous: delete the previous key even if credentials still depend on it")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 || (*keepPrevious && *dropPrevious) || (*force && !*dropPrevious) {
		fmt.Fprintln(stderr, "usage: davd admin rotate-key [--config PATH] [--keep-previous | --drop-previous [--force]]")
		return 2
	}

	cfg, err := loadAdminConfig(ctx, *configPath)
	if err != nil {
		fmt.Fprintf(stderr, "rotate-key: %v\n", err)
		return 1
	}
	// A running server keeps its keys in memory and would keep accepting credentials
	// derived from them until restart, so every mode is offline-only (OBSERVABILITY.md §6.2).
	lock, err := storage.AcquireDataDirLock(cfg.DataDir, "admin rotate-key", buildinfo.Version)
	if err != nil {
		fmt.Fprintf(stderr, "rotate-key: %v (stop the server first)\n", err)
		return 1
	}
	defer func() {
		if err := lock.Release(); err != nil {
			fmt.Fprintf(stderr, "rotate-key: release data dir lock: %v\n", err)
		}
	}()

	if *dropPrevious {
		return dropPreviousMasterKey(ctx, cfg, *force, stdout, stderr)
	}

	oldFP, err := auth.MasterKeyFingerprint(cfg.DataDir)
	if err != nil {
		fmt.Fprintf(stderr, "rotate-key: %v\n", err)
		return 1
	}
	if *keepPrevious && oldFP == "" {
		fmt.Fprintf(stderr, "rotate-key: --keep-previous needs an existing %s\n", auth.MasterKeyFilename)
		return 1
	}
	mk, err := auth.RotateMasterKey(cfg.DataDir, *keepPrevious)
	if err != nil {
		fmt.Fprintf(stderr, "rotate-key: %v\n", err)
		return 1
	}

	mode := "invalidate_all"
	if *keepPrevious {
		mode = "keep_previous"
	}
	audit.Log(ctx, adminLogger(ctx, stderr), audit.EventAdminRotateKey,
		"data_dir", cfg.DataDir,
		"mode", mode,
		"old_key_fingerprint", oldFP,
		"new_key_fingerprint", mk.Fingerprint(),
	)
	if *keepPrevious {
		fmt.Fprintf(stdout, "master key rotated; previous key retained as %s\n", auth.PreviousMasterKeyFilename)
		fmt.Fprintln(stdout, "start davd so credentials are re-keyed on use, then stop it and run: davd admin rotate-key --drop-previous")
		return 0
	}
	fmt.Fprintln(stdout, "master key rotated; all sessions, app passwords, OAuth grants, and stored IdP refresh tokens are invalid once davd starts")
	return 0
}

// dropPreviousMasterKey finishes a routine rotation. It refuses (unless force) while any
// live credential or stored IdP refresh token still depends on the previous key.
func dropPreviousMasterKey(ctx context.Context, cfg *config.Config, force bool, stdout, stderr io.Writer) (code int) {
	prevFP, err := auth.PreviousMasterKeyFingerprint(cfg.DataDir)
	if err != nil {
		fmt.Fprintf(stderr, "rotate-key: %v\n", err)
		return 1
	}
	if prevFP == "" {
		fmt.Fprintln(stdout, "no previous master key is retained; nothing to drop")
		return 0
	}
	activeFP, err := auth.MasterKeyFingerprint(cfg.DataDir)
	if err != nil {
		fmt.Fprintf(stderr, "rotate-key: %v\n", err)
		return 1
	}

	db, err := store.OpenSQLite(ctx, filepath.Join(cfg.DataDir, "davd.db"), store.WithOpenMode(store.OpenModeStrict))
	if err != nil {
		fmt.Fprintf(stderr, "rotate-key: %v\n", err)
		return 1
	}
	defer closeAdminStore(db, stderr, &code)
	staleTokens, staleRefresh, err := countCredentialsNotOnKey(ctx, db, activeFP, time.Now().UTC())
	if err != nil {
		fmt.Fprintf(stderr, "rotate-key: %v\n", err)
		return 1
	}
	if (staleTokens > 0 || staleRefresh > 0) && !force {
		fmt.Fprintf(stderr, "rotate-key: %d live credential(s) and %d stored IdP refresh token(s) still depend on the previous key; "+
			"credentials are re-keyed when next used and refresh tokens at the next hourly revalidation. "+
			"Re-run later, or with --force to invalidate them\n", staleTokens, staleRefresh)
		return 1
	}
	if _, err := auth.DropPreviousMasterKey(cfg.DataDir); err != nil {
		fmt.Fprintf(stderr, "rotate-key: %v\n", err)
		return 1
	}

	audit.Log(ctx, adminLogger(ctx, stderr), audit.EventAdminRotateKey,
		"data_dir", cfg.DataDir,
		"mode", "drop_previous",
		"old_key_fingerprint", prevFP,
		"new_key_fingerprint", activeFP,
		"stale_credentials", staleTokens,
		"stale_refresh_tokens", staleRefresh,
	)
	fmt.Fprintf(stdout, "previous master key dropped (%d credential(s) and %d refresh token(s) invalidated)\n", staleTokens, staleRefresh)
	return 0
}

// countCredentialsNotOnKey counts unrevoked, unexpired credentials whose digest is not
// tagged with activeFP, and stored IdP refresh tokens not sealed as a v2 envelope under
// activeFP. Only users with live credentials count: hourly revalidation re-encrypts
// exactly those, and nothing else reads a refresh token (minting or approving a grant
// requires a fresh login, which stores a new one).
func countCredentialsNotOnKey(ctx context.Context, db store.Store, activeFP string, now time.Time) (tokens, refreshTokens int, err error) {
	toks, err := db.ListAppTokens(ctx)
	if err != nil {
		return 0, 0, err
	}
	for _, t := range toks {
		if t.RevokedAt == nil && now.Before(t.ExpiresAt) && hex.EncodeToString(auth.SecretHashKeyID(t.SecretHash)) != activeFP {
			tokens++
		}
	}
	users, err := db.ListUsersWithActiveAppTokens(ctx, now)
	if err != nil {
		return 0, 0, err
	}
	for _, u := range users {
		if u.DeletedAt == nil && !u.Disabled && len(u.RefreshTokenEnc) > 0 &&
			hex.EncodeToString(auth.RefreshTokenKeyID(u.RefreshTokenEnc)) != activeFP {
			refreshTokens++
		}
	}
	return tokens, refreshTokens, nil
}

func runAdminQuota(ctx context.Context, defaultCfg string, args []string, stdout, stderr io.Writer) (code int) {
	if len(args) == 0 || args[0] != "set" {
		fmt.Fprintln(stderr, "usage: davd admin quota set [--config PATH] <user-id> <size|default>")
		return 2
	}
	fs := flag.NewFlagSet("davd admin quota set", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", defaultCfg, "path to YAML configuration file")
	if err := fs.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	pos := fs.Args()
	if len(pos) != 2 {
		fmt.Fprintln(stderr, "usage: davd admin quota set [--config PATH] <user-id> <size|default>")
		return 2
	}

	userID, sizeArg := pos[0], pos[1]
	var quotaVal *int64
	if !strings.EqualFold(sizeArg, "default") {
		parsed, err := config.ParseByteSize(sizeArg)
		if err != nil {
			fmt.Fprintf(stderr, "invalid quota size %q: %v\n", sizeArg, err)
			return 2
		}
		quotaVal = &parsed
	}

	_, db, err := openAdminStore(ctx, *configPath)
	if err != nil {
		fmt.Fprintf(stderr, "admin quota set: %v\n", err)
		return 1
	}
	defer closeAdminStore(db, stderr, &code)

	if err := db.SetUserQuota(ctx, userID, quotaVal); err != nil {
		fmt.Fprintf(stderr, "set quota: %v\n", err)
		return 1
	}

	auditLog := adminLogger(ctx, stderr)
	audit.Log(ctx, auditLog, audit.EventAdminQuotaSet, "user_id", userID, "quota", sizeArg)
	fmt.Fprintf(stdout, "quota for %s set to %s\n", userID, sizeArg)
	return 0
}

func runAdminReconcile(ctx context.Context, defaultCfg string, args []string, stdout, stderr io.Writer) (code int) {
	fs := flag.NewFlagSet("davd admin reconcile", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", defaultCfg, "path to YAML configuration file")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "usage: davd admin reconcile [--config PATH]")
		return 2
	}

	cfg, db, err := openAdminStore(ctx, *configPath)
	if err != nil {
		fmt.Fprintf(stderr, "admin reconcile: %v\n", err)
		return 1
	}
	defer closeAdminStore(db, stderr, &code)

	// A running server keeps its own counters and would overwrite these results at its next
	// flush, so reconciliation is offline-only (STORAGE.md §7.5).
	lock, err := storage.AcquireDataDirLock(cfg.DataDir, "admin reconcile", buildinfo.Version)
	if err != nil {
		fmt.Fprintf(stderr, "admin reconcile: %v (stop the server first; it reconciles at startup)\n", err)
		return 1
	}
	defer func() {
		if err := lock.Release(); err != nil {
			fmt.Fprintf(stderr, "admin reconcile: release data dir lock: %v\n", err)
		}
	}()

	localStore := storage.NewLocalStore(cfg.DataDir)
	quotaMgr := storage.NewQuotaManager(cfg.DataDir, db)
	if err := preloadQuotaAccounts(ctx, db, cfg.Shares, quotaMgr); err != nil {
		fmt.Fprintf(stderr, "admin reconcile: %v\n", err)
		return 1
	}
	auditLog := adminLogger(ctx, stderr)

	report, err := storage.Reconcile(ctx, localStore, quotaMgr, db.FlushCounters, auditLog)
	if err != nil {
		fmt.Fprintf(stderr, "reconcile failed: %v\n", err)
		return 1
	}

	audit.Log(ctx, auditLog, audit.EventAdminReconcile,
		"users_scanned", report.UsersScanned,
		"shares_scanned", report.SharesScanned,
		"total_bytes", report.TotalBytes,
		"non_nfc_count", report.NonNFCCount,
	)
	fmt.Fprintf(stdout, "reconciled %d users and %d shares (%d total bytes, %d non-NFC paths)\n",
		report.UsersScanned, report.SharesScanned, report.TotalBytes, report.NonNFCCount)
	for _, p := range report.NonNFCPaths {
		fmt.Fprintf(stdout, "non-NFC: %s\n", p)
	}
	if omitted := report.NonNFCCount - len(report.NonNFCPaths); omitted > 0 {
		fmt.Fprintf(stdout, "non-NFC: ... and %d more\n", omitted)
	}
	return 0
}

// preloadQuotaAccounts registers every known user and configured share with quotaMgr so
// reconciliation can zero accounts whose storage root no longer exists.
func preloadQuotaAccounts(ctx context.Context, db store.Store, shares []config.ShareConfig, quotaMgr *storage.QuotaManager) error {
	users, err := db.ListUsers(ctx)
	if err != nil {
		return fmt.Errorf("list users: %w", err)
	}
	for _, u := range users {
		quotaMgr.ConfigureAccount("user:"+u.ID, 0, nil)
	}
	for _, sh := range shares {
		quotaMgr.ConfigureAccount("share:"+sh.Name, 0, nil)
	}
	return nil
}

func runAdminBackup(ctx context.Context, defaultCfg string, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("davd admin backup", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", defaultCfg, "path to YAML configuration file")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	pos := fs.Args()
	if len(pos) != 1 || strings.TrimSpace(pos[0]) == "" {
		fmt.Fprintln(stderr, "usage: davd admin backup [--config PATH] <dest-dir>")
		return 2
	}
	destDir := filepath.Clean(pos[0])

	cfg, err := loadAdminConfig(ctx, *configPath)
	if err != nil {
		fmt.Fprintf(stderr, "admin backup: %v\n", err)
		return 1
	}

	if err := os.MkdirAll(destDir, 0o700); err != nil {
		fmt.Fprintf(stderr, "create backup dir %q: %v\n", destDir, err)
		return 1
	}

	destDB := filepath.Join(destDir, "davd.db")
	if _, err := os.Stat(destDB); err == nil {
		fmt.Fprintf(stderr, "backup destination %q already exists; choose a new directory\n", destDB)
		return 1
	}
	srcDB := filepath.Join(cfg.DataDir, "davd.db")
	if err := store.BackupSQLiteRaw(ctx, srcDB, destDB); err != nil {
		fmt.Fprintf(stderr, "backup sqlite db: %v\n", err)
		return 1
	}

	// Copy davd.key if present (mode 0600).
	srcKey := filepath.Join(cfg.DataDir, auth.MasterKeyFilename)
	keyBackedUp := false
	//nolint:gosec // srcKey is joined from validated cfg.DataDir and fixed MasterKeyFilename
	if keyBytes, err := os.ReadFile(srcKey); err == nil {
		destKey := filepath.Join(destDir, auth.MasterKeyFilename)
		//nolint:gosec // destDir is an explicit CLI backup destination argument
		if err := os.WriteFile(destKey, keyBytes, 0o600); err != nil {
			fmt.Fprintf(stderr, "copy master key: %v\n", err)
			return 1
		}
		keyBackedUp = true
	} else if !errors.Is(err, os.ErrNotExist) {
		fmt.Fprintf(stderr, "read master key %q: %v\n", srcKey, err)
		return 1
	}

	// Copy davd.key.previous if a routine rotation is in progress (mode 0600).
	srcPrevKey := filepath.Join(cfg.DataDir, auth.PreviousMasterKeyFilename)
	prevKeyBackedUp := false
	//nolint:gosec // srcPrevKey is joined from validated cfg.DataDir and fixed PreviousMasterKeyFilename
	if keyBytes, err := os.ReadFile(srcPrevKey); err == nil {
		destKey := filepath.Join(destDir, auth.PreviousMasterKeyFilename)
		//nolint:gosec // destDir is an explicit CLI backup destination argument
		if err := os.WriteFile(destKey, keyBytes, 0o600); err != nil {
			fmt.Fprintf(stderr, "copy previous master key: %v\n", err)
			return 1
		}
		prevKeyBackedUp = true
	} else if !errors.Is(err, os.ErrNotExist) {
		fmt.Fprintf(stderr, "read previous master key %q: %v\n", srcPrevKey, err)
		return 1
	}

	// Copy davd.format if present (mode 0600).
	srcFormat := filepath.Join(cfg.DataDir, storage.FormatFilename)
	formatBackedUp := false
	//nolint:gosec // srcFormat is joined from validated cfg.DataDir and fixed FormatFilename
	if fmtBytes, err := os.ReadFile(srcFormat); err == nil {
		destFormat := filepath.Join(destDir, storage.FormatFilename)
		//nolint:gosec // destDir is an explicit CLI backup destination argument
		if err := os.WriteFile(destFormat, fmtBytes, 0o600); err != nil {
			fmt.Fprintf(stderr, "copy storage format marker: %v\n", err)
			return 1
		}
		formatBackedUp = true
	} else if !errors.Is(err, os.ErrNotExist) {
		fmt.Fprintf(stderr, "read storage format marker %q: %v\n", srcFormat, err)
		return 1
	}

	auditLog := adminLogger(ctx, stderr)
	audit.Log(ctx, auditLog, audit.EventAdminBackup,
		"dest", destDir,
		"key_backed_up", keyBackedUp,
		"previous_key_backed_up", prevKeyBackedUp,
		"format_backed_up", formatBackedUp,
	)
	fmt.Fprintf(stdout, "backup written to %s (davd.db", destDir)
	if keyBackedUp {
		fmt.Fprint(stdout, " + davd.key")
	}
	if prevKeyBackedUp {
		fmt.Fprint(stdout, " + "+auth.PreviousMasterKeyFilename)
	}
	if formatBackedUp {
		fmt.Fprint(stdout, " + davd.format")
	}
	fmt.Fprintln(stdout, ")")
	return 0
}
