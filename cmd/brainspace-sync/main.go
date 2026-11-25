// Command brainspace-sync is BrainSpace's sync server: it stores the encrypted documents of BrainSpace apps and
// hands them to the users' other devices and to the people they share decks with.
//
//	brainspace-sync                          run the server
//	brainspace-sync user add [--admin] <name> [email]  add an account (asks for the password, or reads it from PASSWORD)
//	brainspace-sync user email <name> <email> set the address the account signs in and resets its password with
//	brainspace-sync user passwd <name>       set another password
//	brainspace-sync user disable <name>      block an account and sign it out everywhere
//	brainspace-sync user enable <name>       unblock an account, or approve one that waits for approval
//	brainspace-sync user signout <name>      sign the account out on every device, without blocking it
//	brainspace-sync user delete <name>       delete an account and its decks after asking for the name again;
//	                                         shared decks are deleted for their members too
//	brainspace-sync user admin <name> [off]  make the account an administrator, or a user again
//	brainspace-sync user quota <name> <MB|default>  what the account's decks may hold (0 for no limit)
//	brainspace-sync user list
//	brainspace-sync health                   exit 0 when the running server answers (for the container)
//	brainspace-sync version
package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/mail"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/BrainSpace-app/BrainSpace-Server/internal/config"
	"github.com/BrainSpace-app/BrainSpace-Server/internal/server"
	"github.com/BrainSpace-app/BrainSpace-Server/internal/store"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "brainspace-sync:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if len(args) == 1 && args[0] == "version" {
		fmt.Println(server.Version)
		return nil
	}
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	// for the container's health check: asks the running server
	if len(args) == 1 && args[0] == "health" {
		scheme := "http"
		if cfg.TLSCert != "" {
			scheme = "https"
		}
		client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} //nolint:gosec // its own address
		res, err := client.Get(scheme + "://127.0.0.1" + cfg.Listen + "/healthz")
		if err != nil {
			return err
		}
		res.Body.Close()
		if res.StatusCode != http.StatusOK {
			return fmt.Errorf("the server answered %d", res.StatusCode)
		}
		return nil
	}
	if err := os.MkdirAll(cfg.DataDir, 0o750); err != nil {
		return err
	}
	st, err := store.Open(ctx, cfg.DatabaseURL, cfg.DataDir)
	if err != nil {
		return err
	}
	defer st.Close()

	switch {
	case len(args) == 0 || args[0] == "serve":
		return serve(ctx, cfg, st)
	case args[0] == "user":
		return user(ctx, cfg, st, args[1:])
	}
	return fmt.Errorf("unknown command %q; see the top of cmd/brainspace-sync/main.go or the self-hosting guide", args[0])
}

func serve(ctx context.Context, cfg *config.Config, st *store.Store) error {
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	srv, err := server.New(ctx, cfg, st, log)
	if err != nil {
		return err
	}
	httpServer := &http.Server{Addr: cfg.Listen, Handler: srv.Handler(), ReadHeaderTimeout: 15 * time.Second, IdleTimeout: 2 * time.Minute}
	failed := make(chan error, 1)
	go srv.RemoveLeftImages(ctx)
	go srv.DeleteDueAccounts(ctx)
	go func() {
		database := "SQLite"
		if cfg.DatabaseURL != "" {
			database = "Postgres"
		}
		log.Info("listening", "address", cfg.Listen, "public", cfg.PublicURL, "database", database,
			"local", cfg.Auth.Local.Enabled, "oidc", len(cfg.Auth.OIDC.Providers))
		if !strings.HasPrefix(cfg.PublicURL, "https://") {
			log.Warn("PUBLIC_URL is not https: use this for trying it out only")
		}
		if cfg.TLSCert != "" {
			failed <- httpServer.ListenAndServeTLS(cfg.TLSCert, cfg.TLSKey)
		} else {
			failed <- httpServer.ListenAndServe()
		}
	}()
	select {
	case err := <-failed:
		return err
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return httpServer.Shutdown(shutdown)
	}
}

// password reads a password from PASSWORD or from the terminal's input.
func password() (string, error) {
	if p := os.Getenv("PASSWORD"); p != "" {
		return p, nil
	}
	fmt.Fprint(os.Stderr, "Password (at least 10 characters, shown as you type): ")
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && line == "" {
		return "", errors.New("no password given")
	}
	return strings.TrimRight(line, "\r\n"), nil
}

func confirmDeletion(in io.Reader, out io.Writer, name string, shared []string) error {
	fmt.Fprintf(out, "This deletes %s with all their decks and images, for good.\n", name)
	if len(shared) > 0 {
		fmt.Fprintf(out, "These decks are shared and are deleted for their members too: %s\n", strings.Join(shared, ", "))
	}
	fmt.Fprint(out, "Type the name again to go on: ")
	line, _ := bufio.NewReader(in).ReadString('\n')
	if strings.TrimSpace(line) != name {
		return fmt.Errorf("%s was not deleted: the name typed did not match", name)
	}
	return nil
}

func user(ctx context.Context, cfg *config.Config, st *store.Store, args []string) error {
	if len(args) == 1 && args[0] == "list" {
		users, err := st.Users(ctx)
		if err != nil {
			return err
		}
		for _, u := range users {
			state := ""
			if u.Role == store.RoleAdmin {
				state += "  (admin)"
			}
			switch {
			case u.Quota == nil:
			case *u.Quota == 0:
				state += "  (no quota)"
			default:
				state += fmt.Sprintf("  (quota %d MB)", (*u.Quota+1<<20-1)>>20)
			}
			switch {
			case u.Pending:
				state += "  (waiting for approval)"
			case u.Deleting():
				state += "  (to be deleted " + u.DeleteAt.UTC().Format(time.DateOnly) + ")"
			case u.Disabled:
				state += "  (blocked)"
			}
			fmt.Printf("%s\t%s%s\n", u.Name, u.Email, state)
		}
		return nil
	}
	if len(args) >= 2 && (args[0] == "admin" || args[0] == "quota") {
		return roleOrQuota(ctx, st, args)
	}
	admin := false
	if len(args) >= 1 && args[0] == "add" {
		admin = slices.Contains(args, "--admin")
		args = slices.DeleteFunc(args, func(a string) bool { return a == "--admin" })
	}
	// the email address, where a command takes one
	email := ""
	if len(args) == 3 && (args[0] == "add" || args[0] == "email") {
		email = store.CleanName(args[2])
		if _, err := mail.ParseAddress(email); err != nil || !strings.Contains(email, "@") {
			return fmt.Errorf("%q is not an email address", args[2])
		}
		if other, err := st.UserByEmail(ctx, email); err == nil && other.EmailVerified && other.Name != store.CleanName(args[1]) {
			return fmt.Errorf("the user %s has this email address already", other.Name)
		}
		args = args[:2]
	}
	if len(args) != 2 || (args[0] == "email" && email == "") {
		return errors.New(usage)
	}
	name := store.CleanName(args[1])
	switch args[0] {
	case "add":
		if !server.ValidName(name) {
			return errors.New("a user name has 2 to 63 letters, digits, dots, dashes or underscores")
		}
		p, err := password()
		if err != nil {
			return err
		}
		if len(p) < 10 {
			return errors.New("no account was added: the password needs at least 10 characters")
		}
		create := st.CreateUser
		if email != "" {
			// an address the administrator gives needs no confirming
			create = st.CreateConfirmedUser
		}
		created, err := create(ctx, name, email, server.HashPassword(p))
		if err != nil {
			if errors.Is(err, store.ErrEmailTaken) {
				return fmt.Errorf("another account has the address %s", email)
			}
			if errors.Is(err, store.ErrConflict) {
				return fmt.Errorf("the user %s exists already", name)
			}
			return err
		}
		if admin {
			if err := st.SetRole(ctx, created.ID, store.RoleAdmin); err != nil {
				return fmt.Errorf("added the account %s, but not as an administrator (%v): run user admin %s", name, err, name)
			}
		}
		fmt.Println("Added the account", name)
		return nil
	}
	u, err := st.UserByName(ctx, name)
	if err != nil {
		return fmt.Errorf("there is no user %s", name)
	}
	switch args[0] {
	case "email":
		err := st.SetEmail(ctx, u.ID, email, true)
		if errors.Is(err, store.ErrEmailTaken) {
			return fmt.Errorf("another account has the address %s", email)
		}
		return err

	case "passwd":
		p, err := password()
		if err != nil {
			return err
		}
		if len(p) < 10 {
			return errors.New("the password was not changed: it needs at least 10 characters")
		}
		return st.SetPassword(ctx, u.ID, server.HashPassword(p))
	case "disable":
		return st.SetDisabled(ctx, u.ID, true)
	case "enable":
		return st.SetDisabled(ctx, u.ID, false)
	case "signout":
		if err := st.DeleteSessions(ctx, u.ID); err != nil {
			return err
		}
		fmt.Println("Signed", name, "out on every device")
		return nil
	case "delete":
		shared, err := st.SharedDocs(ctx, u.ID)
		if err != nil {
			return err
		}
		if err := confirmDeletion(os.Stdin, os.Stderr, u.Name, shared); err != nil {
			return err
		}
		docs, err := server.DeleteAccount(ctx, st, cfg.DataDir, u.ID)
		if docs != nil || err == nil {
			fmt.Println("Deleted the account", name)
		}
		for _, d := range docs {
			if len(d.Members) > 0 {
				fmt.Printf("Deleted the shared deck %s for %d members too\n", d.ID, len(d.Members))
			}
		}
		if docs != nil && err != nil {
			return fmt.Errorf("%w\nThey are noted in the table media_cleanup; the running server tries again every hour", err)
		}
		return err
	}
	return fmt.Errorf("unknown command: user %s", args[0])
}

const usage = "usage: brainspace-sync user add [--admin] <name> [email] | email <name> <email> | passwd|disable|enable|signout|delete <name> | admin <name> [off] | quota <name> <MB|default> | list"

func roleOrQuota(ctx context.Context, st *store.Store, args []string) error {
	var set func(id int64) error
	switch {
	case args[0] == "admin" && len(args) == 2:
		set = func(id int64) error { return st.SetRole(ctx, id, store.RoleAdmin) }
	case args[0] == "admin" && len(args) == 3 && args[2] == "off":
		set = func(id int64) error { return st.SetRole(ctx, id, store.RoleUser) }
	case args[0] == "quota" && len(args) == 3 && args[2] == "default":
		set = func(id int64) error { return st.SetQuota(ctx, id, nil) }
	case args[0] == "quota" && len(args) == 3:
		mb, err := strconv.ParseInt(args[2], 10, 64)
		if err != nil || mb < 0 || mb > 1<<40 {
			return fmt.Errorf("the quota is a number of megabytes (0 for no limit) or default, not %q", args[2])
		}
		quota := mb << 20
		set = func(id int64) error { return st.SetQuota(ctx, id, &quota) }
	default:
		return errors.New(usage)
	}
	u, err := st.UserByName(ctx, args[1])
	if errors.Is(err, store.ErrNotFound) {
		return fmt.Errorf("there is no user %s", store.CleanName(args[1]))
	}
	if err != nil {
		return err
	}
	return set(u.ID)
}
