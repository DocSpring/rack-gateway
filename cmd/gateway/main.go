package main

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/getsentry/sentry-go"

	"github.com/DocSpring/rack-gateway/internal/gateway/app"
	"github.com/DocSpring/rack-gateway/internal/gateway/colcrypt"
	"github.com/DocSpring/rack-gateway/internal/gateway/db"
	"github.com/DocSpring/rack-gateway/internal/gateway/jobs"
	jobaudit "github.com/DocSpring/rack-gateway/internal/gateway/jobs/audit"
	"github.com/DocSpring/rack-gateway/internal/gateway/logutil"
	"github.com/DocSpring/rack-gateway/internal/gateway/testbypass"
	"github.com/DocSpring/rack-gateway/internal/gateway/version"
)

// @title Rack Gateway API
// @version 1.0
// @description API for the Rack Gateway administration and proxy services.
// @license.name Apache-2.0
// @license.url https://www.apache.org/licenses/LICENSE-2.0
// @BasePath /api/v1
// @schemes http https
// @securityDefinitions.apiKey SessionCookie
// @in header
// @name Cookie
// @description HttpOnly session cookie issued after OAuth login.
// @securityDefinitions.apiKey CSRFToken
// @in header
// @name X-CSRF-Token
// @description HMAC-derived CSRF token tied to the session, sent with the session cookie on writes.
// @securityDefinitions.apiKey BearerToken
// @in header
// @name Authorization
// @description "Bearer <token>": a CLI session token, or an API token (only the routes its role allows).
func main() {
	// A release build (without the testbypass tag) refuses to run at all while a test bypass is set.
	if err := testbypass.Check(os.Getenv); err != nil {
		log.Fatal(err)
	}
	// The development column key is published in this repository, so a release build never uses it.
	if !testbypass.Compiled && colcrypt.IsDevelopmentKey(os.Getenv(colcrypt.EnvVar)) {
		log.Fatalf("refusing to start: %s is the development key published in this repository", colcrypt.EnvVar)
	}

	handled, err := handleMaintenanceCommand(os.Args)
	if err != nil {
		log.Fatalf("Maintenance command failed: %v", err)
	}
	if handled {
		return
	}

	// If we get here, no maintenance command was recognized.
	// Crash if any arguments were passed (server mode takes no arguments).
	if len(os.Args) > 1 {
		// Sanitize args to prevent log injection
		sanitized := make([]string, len(os.Args[1:]))
		for i, arg := range os.Args[1:] {
			sanitized[i] = logutil.SanitizeForLog(arg)
		}
		log.Fatalf(
			"Server mode does not accept arguments, got: %v\n\nUse 'help' to see available commands",
			sanitized,
		)
	}

	if err := runGatewayServer(); err != nil {
		log.Fatalf("Gateway server error: %v", err)
	}
}

func handleMaintenanceCommand(args []string) (bool, error) {
	if len(args) <= 1 {
		return false, nil
	}

	cmd := args[1]

	// verify-audit is the only command that takes flags.
	if cmd == "verify-audit" {
		return true, verifyAudit(args[2:])
	}

	// Check if this is a valid command first
	var isValidCommand bool
	switch cmd {
	case "migrate", "reset-db", "write-anchor", "build-info", "help", "--help", "-h":
		isValidCommand = true
	}

	// If it's NOT a valid command, return unknown command error immediately
	if !isValidCommand {
		return true, fmt.Errorf("unknown command: %s\n\nUse 'help' to see available commands", cmd)
	}

	// For valid commands, validate no extra arguments
	if len(args) > 2 {
		return true, fmt.Errorf("'%s' command does not accept arguments, got: %v", cmd, args[2:])
	}

	// Execute the command
	switch cmd {
	case "migrate":
		return true, runMigrations()
	case "reset-db":
		return true, resetDatabase()
	case "write-anchor":
		return true, writeAuditAnchor()
	case "build-info":
		fmt.Println(buildInfo())
		return true, nil
	case "help", "--help", "-h":
		helpText := "rack-gateway-api commands:\n" +
			"  (no args)            Start the API server\n" +
			"  migrate             Apply database migrations\n" +
			"  reset-db            Drop and recreate the database (requires env guards)\n" +
			"  write-anchor        Manually trigger an audit anchor write to S3\n" +
			"  build-info          Show the version, commit and whether test bypasses are compiled in\n" +
			"  verify-audit        Verify the audit log hash chain and its S3 anchors\n" +
			"                      [--from N] [--to N] [--hash-v2-from N] [--max-anchor-age 3h] [--no-anchors]\n" +
			"                      (exits non-zero on any integrity failure)"
		fmt.Println(helpText)
		return true, nil
	default:
		// Should never reach here due to isValidCommand check above
		return true, fmt.Errorf("unknown command: %s\n\nUse 'help' to see available commands", cmd)
	}
}

// buildInfo describes this binary. The release workflow checks that the published image reports the test bypasses
// compiled out.
func buildInfo() string {
	compiled := "compiled out"
	if testbypass.Compiled {
		compiled = "compiled in (a testbypass build for development and E2E: never deploy it)"
	}
	return fmt.Sprintf("version: %s\ncommit: %s\ntest bypasses: %s", version.Version, version.CommitHash, compiled)
}

// getAdminDatabaseURL returns the database URL for admin operations (migrations, resets).
// Prefers ADMIN_DATABASE_URL if available, falls back to other connection strings.
func getAdminDatabaseURL() (string, error) {
	return firstDatabaseURL("ADMIN_DATABASE_URL", "RGW_DATABASE_URL", "GATEWAY_DATABASE_URL", "DATABASE_URL")
}

// firstDatabaseURL returns the first of the named environment variables that is set.
func firstDatabaseURL(names ...string) (string, error) {
	for _, name := range names {
		if dsn := os.Getenv(name); dsn != "" {
			return dsn, nil
		}
	}
	return "", fmt.Errorf("one of %s is required", strings.Join(names, ", "))
}

func runMigrations() error {
	// A deploy migrates before it promotes the new release, so refusing weak secrets here stops the deploy before
	// the release could start and refuse them itself.
	if err := app.CheckReleaseSecrets(os.Getenv); err != nil {
		return err
	}
	dsn, err := getAdminDatabaseURL()
	if err != nil {
		return err
	}

	database, err := db.NewWithPoolConfigAndMigration(dsn, nil, true)
	if err != nil {
		return fmt.Errorf("open database: %w", err)
	}
	defer closeDatabase(database)

	fmt.Println("Database migrations applied")
	return nil
}

func resetDatabase() error {
	dsn, err := getAdminDatabaseURL()
	if err != nil {
		return err
	}

	database, err := db.NewWithPoolConfigAndMigration(dsn, nil, false)
	if err != nil {
		return fmt.Errorf("open database: %w", err)
	}
	defer closeDatabase(database)

	if err := database.ResetDatabase(); err != nil {
		return fmt.Errorf("reset database: %w", err)
	}
	fmt.Println("Database reset complete")
	return nil
}

func closeDatabase(database *db.Database) {
	if database == nil {
		return
	}
	if err := database.Close(); err != nil {
		log.Printf("Warning: failed to close database: %v", err)
	}
}

func writeAuditAnchor() error {
	// Load audit anchor configuration from environment
	anchorConfig, err := jobs.NewAuditAnchorConfigFromEnv()
	if err != nil {
		return fmt.Errorf("failed to load audit anchor config: %w", err)
	}
	if anchorConfig == nil {
		return fmt.Errorf("audit anchor not configured - set AUDIT_ANCHOR_BUCKET and AUDIT_ANCHOR_CHAIN_ID")
	}

	// Connect to database
	database, err := db.NewFromEnv()
	if err != nil {
		return fmt.Errorf("failed to connect to database: %w", err)
	}
	defer closeDatabase(database)

	worker := jobaudit.NewAnchorWriterWorker(database, anchorConfig.S3Client, anchorConfig.Bucket, anchorConfig.ChainID)

	// Write this hour's anchor directly (synchronously), for the hour by the database's clock. It takes the same
	// lock as the periodic job, and fails rather than waits while another anchor write holds it.
	fmt.Println("Writing audit anchor to S3...")
	if err := worker.WriteCurrentAnchor(context.Background()); err != nil {
		return fmt.Errorf("failed to write anchor: %w", err)
	}

	fmt.Println("✓ Audit anchor written to S3 successfully")
	return nil
}

func runGatewayServer() error {
	if testbypass.Compiled {
		log.Println("WARNING: test bypasses are compiled into this build (testbypass tag). Never deploy it.")
	}
	application, err := app.New()
	if err != nil {
		return fmt.Errorf("initialize app: %w", err)
	}
	defer application.Cleanup()

	srv := &http.Server{
		Addr:              ":" + application.Config.Port,
		Handler:           application.Router(),
		ReadHeaderTimeout: 30 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		log.Printf("Starting server on port %s", application.Config.Port)
		log.Printf("Visit the web UI at http://localhost:%s/", application.Config.Port)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			errCh <- fmt.Errorf("server failed: %w", err)
		}
	}()

	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)

	var shutdownErr error
	select {
	case sig := <-quit:
		log.Printf("Shutting down server (%s)...", sig)
	case err := <-errCh:
		shutdownErr = err
	}

	if shutdownErr != nil {
		return shutdownErr
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	if err := srv.Shutdown(ctx); err != nil {
		return fmt.Errorf("graceful shutdown failed: %w", err)
	}

	sentry.Flush(5 * time.Second)
	log.Println("Server exited")
	return nil
}
