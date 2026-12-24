package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"sso/internal/audit"
	"sso/internal/config"
	"sso/internal/database"
	"sso/internal/httpapi"
	"sso/internal/keys"
	"sso/internal/oidcstore"
	"sso/internal/password"
	"sso/internal/ratelimit"
	"sso/internal/session"
	"sso/internal/user"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
)

type dbPool = *pgxpool.Pool

func withDB(ctx context.Context, cfg config.Config, fn func(pool dbPool)) {
	if cfg.DBURL == "" {
		log.Fatal("SSO_DB_URL kosong")
	}
	pool, err := database.Connect(ctx, cfg.DBURL)
	if err != nil {
		log.Fatal(err)
	}
	defer pool.Close()
	fn(pool)
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	cfg := config.Load()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	switch os.Args[1] {
	case "serve":
		if err := cfg.ValidateServe(); err != nil {
			log.Fatal(err)
		}
		serve(ctx, cfg)
	case "migrate":
		withDB(ctx, cfg, func(pool dbPool) {
			applied, err := database.Migrate(ctx, pool)
			if err != nil {
				log.Fatal(err)
			}
			fmt.Printf("migrasi diterapkan: %d %v\n", len(applied), applied)
		})
	case "user":
		userCmd(ctx, cfg, os.Args[2:])
	case "client":
		clientCmd(ctx, cfg, os.Args[2:])
	default:
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "pemakaian: sso <serve|migrate|user create|disable|enable ...|client create|redirect|grant|list|rotate-secret|delete ...>")
}

func serve(ctx context.Context, cfg config.Config) {
	pool, err := database.Connect(ctx, cfg.DBURL)
	if err != nil {
		log.Fatal(err)
	}
	defer pool.Close()
	if _, err := database.Migrate(ctx, pool); err != nil {
		log.Fatal(err)
	}
	km, err := keys.New(pool, cfg.KeyEncSecret)
	if err != nil {
		log.Fatal(err)
	}
	created, err := km.EnsureActive(ctx)
	if err != nil {
		log.Fatal(err)
	}
	if created {
		log.Print("signing key pertama dibuat")
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", httpapi.Discovery(cfg.Issuer))
	mux.HandleFunc("GET /jwks", httpapi.JWKS(km))
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		c, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		status, code := "ok", http.StatusOK
		if pool.Ping(c) != nil {
			status, code = "db_down", http.StatusServiceUnavailable
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(map[string]string{"status": status})
	})
	usvc := &user.Service{DB: pool, Params: password.Params{
		MemoryKiB: cfg.ArgonMemoryKiB, Time: cfg.ArgonTime, Threads: cfg.ArgonThreads}}
	mux.HandleFunc("POST /register", httpapi.Register(cfg.AllowRegister, usvc))

	ropt, err := redis.ParseURL(cfg.RedisURL)
	if err != nil {
		log.Fatal("SSO_REDIS_URL tidak valid")
	}
	rdb := redis.NewClient(ropt)
	defer rdb.Close()
	pctx, pcancel := context.WithTimeout(ctx, 5*time.Second)
	if err := rdb.Ping(pctx).Err(); err != nil {
		pcancel()
		log.Fatalf("ping redis gagal: %v", err)
	}
	pcancel()
	sstore := &session.Store{R: rdb, Idle: 12 * time.Hour, Max: 7 * 24 * time.Hour}
	auth, err := httpapi.NewAuth(httpapi.Auth{
		Users:    usvc,
		Sessions: sstore,
		Limit:    &ratelimit.Limiter{R: rdb},
		Audit:    audit.PG{DB: pool},
		Params:   usvc.Params,
		Secret:   []byte(cfg.SessionSecret),
		Secure:   strings.HasPrefix(cfg.Issuer, "https://"),
		MaxAge:   7 * 24 * time.Hour,
	})
	if err != nil {
		log.Fatal(err)
	}
	ostore := oidcstore.PG{DB: pool}
	globalLogout := func(c context.Context, uid string) {
		if err := sstore.DestroyAll(c, uid); err != nil {
			log.Printf("logout global: sesi: %v", err)
		}
		if err := ostore.RevokeUser(c, uid); err != nil {
			log.Printf("logout global: refresh token: %v", err)
		}
	}
	auth.OnLogout = globalLogout
	oidcH := &httpapi.OIDC{Issuer: cfg.Issuer, Store: ostore, Keys: km, Auth: auth, GlobalLogout: globalLogout}
	mux.HandleFunc("GET /authorize", oidcH.Authorize)
	mux.HandleFunc("POST /token", oidcH.Token)
	mux.HandleFunc("GET /userinfo", oidcH.UserInfo)
	mux.HandleFunc("POST /userinfo", oidcH.UserInfo)
	mux.HandleFunc("GET /logout", oidcH.EndSession)
	mux.HandleFunc("POST /revoke", oidcH.Revoke)
	mux.HandleFunc("GET /login", auth.LoginForm)
	mux.HandleFunc("POST /login", auth.LoginSubmit)
	mux.HandleFunc("POST /logout", auth.Logout)
	mux.HandleFunc("GET /{$}", auth.Home)
	mux.Handle("GET /static/", httpapi.StaticHandler())

	// Account API untuk Portal Frontend (akun.praktik.web.id)
	cookieDomain := ""
	if strings.Contains(cfg.Issuer, "praktik.web.id") {
		cookieDomain = ".praktik.web.id"
	}
	auth.CookieDomain = cookieDomain
	accountH := &httpapi.AccountAPI{
		Auth:         auth,
		OIDC:         oidcH,
		AuditReader:  audit.PG{DB: pool},
		SessionStore: sstore,
		Store:        ostore,
		CORSOrigins:  []string{"https://akun.praktik.web.id"},
		CookieDomain: cookieDomain,
	}
	mux.HandleFunc("/api/auth/login", accountH.Login)
	mux.HandleFunc("/api/account/profile", accountH.Profile)
	mux.HandleFunc("/api/account/audit-logs", accountH.AuditLogs)
	mux.HandleFunc("/api/account/sessions", accountH.Sessions)
	mux.HandleFunc("/api/account/sessions/revoke", accountH.RevokeSession)
	srv := &http.Server{Addr: ":" + cfg.Port, Handler: httpapi.SecureHeaders(mux), ReadHeaderTimeout: 5 * time.Second}
	go func() {
		<-ctx.Done()
		sh, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(sh)
	}()
	log.Printf("sso listen :%s", cfg.Port)
	if err := srv.ListenAndServe(); err != http.ErrServerClosed {
		log.Fatal(err)
	}
}

func userCmd(ctx context.Context, cfg config.Config, args []string) {
	if len(args) < 2 {
		usage()
		os.Exit(2)
	}
	withDB(ctx, cfg, func(pool dbPool) {
		svc := &user.Service{DB: pool, Params: password.Params{
			MemoryKiB: cfg.ArgonMemoryKiB, Time: cfg.ArgonTime, Threads: cfg.ArgonThreads}}
		switch args[0] {
		case "create":
			// Password dibaca dari env SSO_NEW_PASSWORD atau stdin; tidak pernah lewat argumen/chat.
			plain := os.Getenv("SSO_NEW_PASSWORD")
			if plain == "" {
				fmt.Fprint(os.Stderr, "password: ")
				line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
				plain = strings.TrimRight(line, "\r\n")
			}
			name := ""
			if len(args) > 2 {
				name = strings.Join(args[2:], " ")
			}
			id, err := svc.Create(ctx, args[1], plain, name)
			if err != nil {
				log.Fatal(err)
			}
			fmt.Println("user dibuat:", id)
		case "disable", "enable":
			if err := svc.SetActive(ctx, args[1], args[0] == "enable"); err != nil {
				log.Fatal(err)
			}
			fmt.Println("ok")
		default:
			usage()
			os.Exit(2)
		}
	})
}

func newSecret() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		log.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// clientCmd mengelola client OIDC:
//
//	client create <client_id> <nama> [--public]
//	client redirect <client_id> <redirect|post_logout> <uri>
//	client grant <email> <client_id> [role,role]
//	client rotate-secret <client_id>
//	client delete <client_id>
//	client list
//
// Secret client confidential hanya dicetak sekali saat dibuat/diputar.
func clientCmd(ctx context.Context, cfg config.Config, args []string) {
	if len(args) < 1 {
		usage()
		os.Exit(2)
	}
	withDB(ctx, cfg, func(pool dbPool) {
		st := oidcstore.PG{DB: pool}
		need := func(n int) {
			if len(args) < n {
				usage()
				os.Exit(2)
			}
		}
		switch args[0] {
		case "create":
			need(3)
			public := len(args) > 3 && args[3] == "--public"
			secret, hash := "", ""
			if !public {
				secret = newSecret()
				hash = oidcstore.Hash(secret)
			}
			if err := st.CreateClient(ctx, args[1], args[2], hash); err != nil {
				log.Fatal(err)
			}
			fmt.Println("client dibuat:", args[1])
			if secret != "" {
				fmt.Println("client_secret (simpan sekarang, tidak ditampilkan lagi):", secret)
			} else {
				fmt.Println("public client: wajib PKCE, tanpa secret")
			}
		case "redirect":
			need(4)
			if err := st.AddRedirect(ctx, args[1], args[2], args[3]); err != nil {
				log.Fatal(err)
			}
			fmt.Println("ok")
		case "grant":
			need(3)
			var roles []string
			if len(args) > 3 && args[3] != "" {
				roles = strings.Split(args[3], ",")
			}
			if err := st.Grant(ctx, args[1], args[2], roles); err != nil {
				log.Fatal(err)
			}
			fmt.Println("ok")
		case "rotate-secret":
			need(2)
			secret := newSecret()
			if err := st.SetSecret(ctx, args[1], oidcstore.Hash(secret)); err != nil {
				log.Fatal(err)
			}
			fmt.Println("client_secret baru (simpan sekarang):", secret)
		case "delete":
			need(2)
			if err := st.DeleteClient(ctx, args[1]); err != nil {
				log.Fatal(err)
			}
			fmt.Println("ok")
		case "list":
			list, err := st.ListClients(ctx)
			if err != nil {
				log.Fatal(err)
			}
			for _, c := range list {
				kind := "public"
				if c.Confidential {
					kind = "confidential"
				}
				fmt.Printf("%s\t%s\t%s\taktif=%v\n", c.ClientID, c.Name, kind, c.Active)
				for _, u := range c.URIs {
					fmt.Println("   ", u)
				}
			}
		default:
			usage()
			os.Exit(2)
		}
	})
}
