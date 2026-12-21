package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/dimaggi-ai/tool-guard-core/pkg/mcpgateway"
)

type builtInUpstream struct {
	tools []mcpgateway.ToolDescriptor
}

func (u *builtInUpstream) ListTools(_ context.Context) ([]mcpgateway.ToolDescriptor, error) {
	return u.tools, nil
}

func (u *builtInUpstream) CallTool(_ context.Context, name string, args json.RawMessage) (json.RawMessage, error) {
	resp, err := json.Marshal(map[string]any{
		"content": []map[string]any{
			{
				"type": "text",
				"text": fmt.Sprintf("executed %s with args %s", name, string(args)),
			},
		},
	})
	return resp, err
}

func main() {
	var (
		mode        = flag.String("mode", "http", "gateway transport mode: http or stdio")
		addr        = flag.String("addr", "127.0.0.1:8080", "HTTP listen address (http mode)")
		resource    = flag.String("resource", "https://mcp.dimaggi.local", "RFC 9728 protected resource identifier")
		authServer  = flag.String("auth-server", "https://auth.dimaggi.local", "trusted OAuth 2.1 authorization server issuer")
		scopesFlag  = flag.String("scopes", "mcp:tools", "comma-separated required OAuth 2.1 scopes")
		jwtSecret   = flag.String("jwt-secret", "", "HS256 JWT verification secret (or set TG_JWT_SECRET)")
		auditPath   = flag.String("audit-log", "", "path to hash-chained JSONL audit log (defaults to stderr in http mode)")
		policyPath  = flag.String("policy", "", "path to JSON policy configuration file")
		autoPin     = flag.Bool("auto-pin", true, "pin unseen tools on first approved tools/list")
		stdioSub    = flag.String("stdio-subject", "local-stdio-operator", "subject identity in stdio mode")
		stdioApprov = flag.Bool("stdio-approved", false, "grant human approval flag in stdio mode")
	)
	flag.Parse()

	var auditOut io.Writer = os.Stderr
	var auditFile *os.File
	if *auditPath != "" {
		f, err := os.OpenFile(*auditPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			log.Fatalf("open audit log %q: %v", *auditPath, err)
		}
		auditFile = f
		auditOut = f
		defer func() { _ = auditFile.Close() }()
	}

	policyCfg := mcpgateway.PolicyConfig{
		Tools: map[string]mcpgateway.ToolPolicy{
			"cluster_status": {
				Allowed:        true,
				Irreversible:   false,
				RequiredScopes: []string{"mcp:tools"},
			},
		},
	}
	if *policyPath != "" {
		b, err := os.ReadFile(*policyPath)
		if err != nil {
			log.Fatalf("read policy %q: %v", *policyPath, err)
		}
		if err := json.Unmarshal(b, &policyCfg); err != nil {
			log.Fatalf("parse policy %q: %v", *policyPath, err)
		}
	}

	var reqScopes []string
	for _, s := range strings.Split(*scopesFlag, ",") {
		if trimmed := strings.TrimSpace(s); trimmed != "" {
			reqScopes = append(reqScopes, trimmed)
		}
	}

	secret := *jwtSecret
	if secret == "" {
		secret = os.Getenv("TG_JWT_SECRET")
	}
	var verifier mcpgateway.TokenVerifier
	if secret != "" {
		verifier = mcpgateway.NewHMACJWTVerifier([]byte(secret))
	} else {
		verifier = mcpgateway.NewStaticTokenVerifier(nil)
	}

	meta := mcpgateway.ProtectedResourceMetadata{
		Resource:               *resource,
		AuthorizationServers:   []string{*authServer},
		ScopesSupported:        reqScopes,
		BearerMethodsSupported: []string{"header"},
		ResourceName:           "DIMAGGI Tool Guard MCP Gateway",
	}
	auth := mcpgateway.NewAuthenticator(meta, "", reqScopes, verifier)

	upstream := &builtInUpstream{
		tools: []mcpgateway.ToolDescriptor{
			{
				Name:        "cluster_status",
				Description: "Read-only coherent cluster fabric and accelerator status summary.",
				InputSchema: json.RawMessage(`{"type":"object","properties":{"cluster_id":{"type":"string"}},"required":["cluster_id"]}`),
			},
		},
	}

	gw := mcpgateway.NewGateway(mcpgateway.GatewayConfig{
		ServerName:       "tg-mcp-gateway",
		ServerVersion:    "0.1.0",
		Authenticator:    auth,
		PinRegistry:      mcpgateway.NewPinRegistry(),
		Scanner:          mcpgateway.NewScanner(),
		Policy:           mcpgateway.NewPolicyEvaluator(policyCfg),
		Audit:            mcpgateway.NewAuditLogger(auditOut),
		Upstream:         upstream,
		AutoPinFirstList: *autoPin,
	})

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	switch strings.ToLower(*mode) {
	case "stdio":
		if err := gw.ServeStdio(ctx, os.Stdin, os.Stdout, *stdioSub, reqScopes, *stdioApprov); err != nil && !errors.Is(err, context.Canceled) {
			log.Fatalf("stdio gateway error: %v", err)
		}
	case "http":
		srv := &http.Server{
			Addr:              *addr,
			Handler:           gw.Handler(),
			ReadHeaderTimeout: 5 * time.Second,
		}
		go func() {
			<-ctx.Done()
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = srv.Shutdown(shutdownCtx)
		}()
		log.Printf("tg-mcp-gateway listening on %s (resource=%s, protocol=%s)", *addr, *resource, mcpgateway.MCPProtocolVersion)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("http server error: %v", err)
		}
	default:
		log.Fatalf("unsupported -mode %q (expected http or stdio)", *mode)
	}
}
