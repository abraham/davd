package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/abraham/davd/internal/auth"
	"github.com/abraham/davd/internal/config"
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

	switch rest[0] {
	case "users":
		return runAdminUsers(ctx, *configPath, rest[1:], stdout, stderr)
	case "tokens":
		return runAdminTokens(ctx, *configPath, rest[1:], stdout, stderr)
	case "rotate-key":
		return runAdminRotateKey(*configPath, rest[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "unknown admin command %q\n", rest[0])
		printAdminUsage(stderr)
		return 2
	}
}

func printAdminUsage(w io.Writer) {
	fmt.Fprintln(w, "usage: davd admin [--config PATH] <users|tokens|rotate-key> ...")
	fmt.Fprintln(w, "  users list|show <user-id>|disable <user-id>|enable <user-id>")
	fmt.Fprintln(w, "  tokens list [--user <user-id>]|revoke <key-id>")
	fmt.Fprintln(w, "  rotate-key")
}

func openAdminStore(ctx context.Context, configPath string) (*config.Config, *store.SQLiteStore, error) {
	cfg, err := config.Load(configPath)
	if err != nil {
		return nil, nil, err
	}
	db, err := store.OpenSQLite(ctx, filepath.Join(cfg.DataDir, "davd.db"))
	if err != nil {
		return nil, nil, err
	}
	return cfg, db, nil
}

func runAdminUsers(ctx context.Context, defaultCfg string, args []string, stdout, stderr io.Writer) int {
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
	defer db.Close()

	auditLog := newLogger(stderr)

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
		_ = tw.Flush()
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
		auditLog.Info("admin user status updated",
			"audit", true,
			"event", "admin_user_"+action,
			"user_id", pos[0],
		)
		fmt.Fprintf(stdout, "user %s %sd\n", pos[0], action)
		return 0

	default:
		fmt.Fprintf(stderr, "unknown users subcommand %q\n", action)
		printAdminUsage(stderr)
		return 2
	}
}

func runAdminTokens(ctx context.Context, defaultCfg string, args []string, stdout, stderr io.Writer) int {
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
	defer db.Close()

	auditLog := newLogger(stderr)

	switch action {
	case "list":
		if len(pos) != 0 {
			fmt.Fprintln(stderr, "usage: davd admin tokens list [--user <user-id>]")
			return 2
		}
		var tokens []*store.AppToken
		if *userFilter != "" {
			tokens, err = db.ListUserAppTokens(ctx, *userFilter)
			if err != nil {
				fmt.Fprintf(stderr, "list tokens: %v\n", err)
				return 1
			}
		} else {
			users, err := db.ListUsers(ctx)
			if err != nil {
				fmt.Fprintf(stderr, "list users: %v\n", err)
				return 1
			}
			for _, u := range users {
				ut, err := db.ListUserAppTokens(ctx, u.ID)
				if err != nil {
					fmt.Fprintf(stderr, "list tokens for %s: %v\n", u.ID, err)
					return 1
				}
				tokens = append(tokens, ut...)
			}
		}

		tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "KEY_ID\tUSER_ID\tNAME\tREAD_ONLY\tPATH_PREFIX\tEXPIRES\tREVOKED")
		for _, tok := range tokens {
			revStr := ""
			if tok.RevokedAt != nil {
				revStr = tok.RevokedAt.UTC().Format(time.RFC3339)
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%t\t%s\t%s\t%s\n",
				tok.KeyID, tok.UserID, tok.Name, tok.ReadOnly, tok.PathPrefix,
				tok.ExpiresAt.UTC().Format(time.RFC3339), revStr)
		}
		_ = tw.Flush()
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
		auditLog.Info("admin revoked app password",
			"audit", true,
			"event", "admin_token_revoke",
			"key_id", pos[0],
		)
		fmt.Fprintf(stdout, "token %s revoked\n", pos[0])
		return 0

	default:
		fmt.Fprintf(stderr, "unknown tokens subcommand %q\n", action)
		printAdminUsage(stderr)
		return 2
	}
}

func runAdminRotateKey(defaultCfg string, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("davd admin rotate-key", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", defaultCfg, "path to YAML configuration file")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "usage: davd admin rotate-key [--config PATH]")
		return 2
	}

	cfg, err := config.Load(*configPath)
	if err != nil {
		fmt.Fprintf(stderr, "rotate-key: %v\n", err)
		return 1
	}
	if _, err := auth.RotateMasterKey(cfg.DataDir); err != nil {
		fmt.Fprintf(stderr, "rotate-key: %v\n", err)
		return 1
	}

	auditLog := newLogger(stderr)
	auditLog.Info("master key rotated; restart davd to invalidate all sessions, app passwords, and refresh tokens",
		"audit", true,
		"event", "admin_rotate_key",
		"data_dir", cfg.DataDir,
	)
	fmt.Fprintln(stdout, "master key rotated")
	return 0
}
