package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

func main() {
	healthcheck := flag.Bool("healthcheck", false, "run local healthcheck against HEALTH_LISTEN_ADDR and exit")
	flag.Parse()

	if *healthcheck {
		os.Exit(runHealthcheck())
	}

	log.SetFlags(log.LstdFlags | log.LUTC)

	cfg, err := loadConfig()
	if err != nil {
		log.Fatalf("config error: %v", err)
	}

	guard := newSSRFGuard(cfg)
	gw := newGateway(cfg, guard)

	srv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           gw,
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}

	var healthSrv *http.Server
	if cfg.HealthListenAddr != "" {
		hmux := http.NewServeMux()
		hmux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok\n"))
		})
		healthSrv = &http.Server{
			Addr:              cfg.HealthListenAddr,
			Handler:           hmux,
			ReadHeaderTimeout: 5 * time.Second,
			IdleTimeout:       15 * time.Second,
			MaxHeaderBytes:    8 << 10,
		}
		go func() {
			if err := healthSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				log.Printf("health server error: %v", err)
			}
		}()
	}

	log.Printf("fetchgate starting listen=%s health=%s tokens=%d path_token=%v max_concurrent=%d max_redirects=%d max_body=%d blocked_cidrs=%d allow_ipv6=%v",
		cfg.ListenAddr, cfg.HealthListenAddr, len(cfg.ProxyTokenHashes), cfg.AllowPathToken,
		cfg.MaxConcurrent, cfg.MaxRedirects, cfg.MaxRequestBodyBytes, len(cfg.BlockedPrefixes), cfg.AllowIPv6)

	errCh := make(chan error, 1)
	go func() {
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			errCh <- err
		}
		close(errCh)
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	select {
	case sig := <-sigCh:
		log.Printf("received signal %s, shutting down...", sig)
	case err := <-errCh:
		if err != nil {
			log.Fatalf("server error: %v", err)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	if healthSrv != nil {
		_ = healthSrv.Shutdown(ctx)
	}
	if err := srv.Shutdown(ctx); err != nil {
		log.Printf("shutdown error: %v", err)
	}
	gw.CloseIdleConnections()
	log.Printf("fetchgate stopped")
}

func runHealthcheck() int {
	addr, ok := os.LookupEnv("HEALTH_LISTEN_ADDR")
	if !ok {
		addr = "127.0.0.1:18081"
	}
	addr = strings.TrimSpace(addr)
	if addr == "" {
		fmt.Fprintln(os.Stderr, "healthcheck disabled: HEALTH_LISTEN_ADDR is empty")
		return 1
	}
	if strings.HasPrefix(addr, ":") {
		addr = "127.0.0.1" + addr
	} else if strings.HasPrefix(addr, "0.0.0.0:") {
		addr = "127.0.0.1:" + strings.TrimPrefix(addr, "0.0.0.0:")
	}
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get(fmt.Sprintf("http://%s/healthz", addr))
	if err != nil {
		fmt.Fprintf(os.Stderr, "healthcheck failed: %v\n", err)
		return 1
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		fmt.Fprintf(os.Stderr, "healthcheck status: %d\n", resp.StatusCode)
		return 1
	}
	return 0
}
