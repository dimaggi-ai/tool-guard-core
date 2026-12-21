package mcpgateway

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
)

const (
	// MCPProtocolVersion is the MCP specification version advertised by the gateway.
	MCPProtocolVersion = "2026-07-28"

	// JSON-RPC 2.0 standard & Tool Guard application error codes.
	CodeParseError      = -32700
	CodeInvalidRequest  = -32600
	CodeMethodNotFound  = -32601
	CodeInvalidParams   = -32602
	CodeInternalError   = -32603
	CodeToolGuardDenied = -32003
	CodeAuditFailure    = -32004

	// ApprovalHeader is the explicit human approval header for irreversible tools.
	ApprovalHeader = "X-ToolGuard-Human-Approval"
	// ReceiptHeader carries the SHA-256 hash of the audit receipt on HTTP responses.
	ReceiptHeader = "X-ToolGuard-Receipt-Hash"
)

// JSONRPCRequest represents an MCP JSON-RPC 2.0 request.
type JSONRPCRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

// JSONRPCError represents a JSON-RPC 2.0 error object.
type JSONRPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

// JSONRPCResponse represents an MCP JSON-RPC 2.0 response.
type JSONRPCResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *JSONRPCError   `json:"error,omitempty"`
}

// Upstream abstracts the downstream MCP server being protected by the gateway.
type Upstream interface {
	ListTools(ctx context.Context) ([]ToolDescriptor, error)
	CallTool(ctx context.Context, name string, args json.RawMessage) (json.RawMessage, error)
}

// GatewayConfig wires all Tool Guard security layers into a unified MCP gateway.
type GatewayConfig struct {
	ServerName       string
	ServerVersion    string
	Authenticator    *Authenticator
	PinRegistry      *PinRegistry
	Scanner          *Scanner
	Policy           *PolicyEvaluator
	Audit            *AuditLogger
	Upstream         Upstream
	AutoPinFirstList bool
	MaxRequestBytes  int64
}

// Gateway is the unified MCP JSON-RPC 2.0 Streamable-HTTP and stdio security gateway.
type Gateway struct {
	serverName       string
	serverVersion    string
	auth             *Authenticator
	pins             *PinRegistry
	scanner          *Scanner
	policy           *PolicyEvaluator
	audit            *AuditLogger
	upstream         Upstream
	autoPinFirstList bool
	maxRequestBytes  int64
}

// NewGateway creates a fail-closed MCP security gateway.
func NewGateway(cfg GatewayConfig) *Gateway {
	name := cfg.ServerName
	if name == "" {
		name = "tg-mcp-gateway"
	}
	ver := cfg.ServerVersion
	if ver == "" {
		ver = "0.1.0"
	}
	pins := cfg.PinRegistry
	if pins == nil {
		pins = NewPinRegistry()
	}
	scanner := cfg.Scanner
	if scanner == nil {
		scanner = NewScanner()
	}
	policy := cfg.Policy
	if policy == nil {
		policy = NewPolicyEvaluator(PolicyConfig{})
	}
	maxReq := cfg.MaxRequestBytes
	if maxReq <= 0 {
		maxReq = 2 << 20 // 2 MiB
	}
	return &Gateway{
		serverName:       name,
		serverVersion:    ver,
		auth:             cfg.Authenticator,
		pins:             pins,
		scanner:          scanner,
		policy:           policy,
		audit:            cfg.Audit,
		upstream:         cfg.Upstream,
		autoPinFirstList: cfg.AutoPinFirstList,
		maxRequestBytes:  maxReq,
	}
}

// Handler returns the HTTP mux serving:
//   - GET /.well-known/oauth-protected-resource (RFC 9728 metadata)
//   - GET /healthz
//   - POST /mcp (Streamable-HTTP MCP JSON-RPC 2.0)
func (g *Gateway) Handler() http.Handler {
	mux := http.NewServeMux()
	if g.auth != nil {
		mux.HandleFunc("/.well-known/oauth-protected-resource", g.auth.MetadataHandler())
	} else {
		mux.HandleFunc("/.well-known/oauth-protected-resource", func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "oauth metadata not configured", http.StatusNotFound)
		})
	}
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"status":   "ok",
			"service":  g.serverName,
			"protocol": MCPProtocolVersion,
		})
	})
	mux.HandleFunc("/mcp", g.handleMCPHTTP)
	return mux
}

type callContext struct {
	Subject       string
	Scopes        []string
	HumanApproved bool
}

func (g *Gateway) handleMCPHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// Stage 1: OAuth 2.1 + RFC 9728 authentication (fail-closed if configured).
	var cc callContext
	if g.auth != nil {
		claims, err := g.auth.AuthenticateRequest(r)
		if err != nil {
			if errors.Is(err, ErrInsufficientScope) {
				g.auth.WriteInsufficientScope(w, g.auth.RequiredScopes)
				return
			}
			g.auth.WriteUnauthorized(w, err.Error())
			return
		}
		cc.Subject = claims.Subject
		cc.Scopes = claims.Scopes
	} else {
		// Fail closed if HTTP endpoint is exposed without an Authenticator.
		http.Error(w, "gateway authenticator not configured (fail-closed)", http.StatusUnauthorized)
		return
	}

	if strings.EqualFold(strings.TrimSpace(r.Header.Get(ApprovalHeader)), "approved") {
		cc.HumanApproved = true
	}

	limited := io.LimitReader(r.Body, g.maxRequestBytes+1)
	body, err := io.ReadAll(limited)
	if err != nil {
		writeJSONRPC(w, http.StatusBadRequest, JSONRPCResponse{
			JSONRPC: "2.0",
			Error:   &JSONRPCError{Code: CodeParseError, Message: "failed to read request body"},
		}, "")
		return
	}
	if int64(len(body)) > g.maxRequestBytes {
		writeJSONRPC(w, http.StatusRequestEntityTooLarge, JSONRPCResponse{
			JSONRPC: "2.0",
			Error:   &JSONRPCError{Code: CodeInvalidRequest, Message: "request body exceeds maximum allowed size"},
		}, "")
		return
	}

	resp, receiptHash := g.ProcessJSONRPC(r.Context(), body, cc)
	writeJSONRPC(w, http.StatusOK, resp, receiptHash)
}

func writeJSONRPC(w http.ResponseWriter, status int, resp JSONRPCResponse, receiptHash string) {
	if receiptHash != "" {
		w.Header().Set(ReceiptHeader, receiptHash)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(resp)
}

// ServeStdio runs the MCP JSON-RPC 2.0 gateway over line-delimited stdio using
// the exact same schema-pinning, injection-scanning, fail-closed policy, and
// hash-chained audit pipeline as Streamable-HTTP.
func (g *Gateway) ServeStdio(ctx context.Context, r io.Reader, w io.Writer, subject string, scopes []string, humanApproved bool) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), int(g.maxRequestBytes))
	cc := callContext{
		Subject:       subject,
		Scopes:        scopes,
		HumanApproved: humanApproved,
	}

	for sc.Scan() {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		resp, _ := g.ProcessJSONRPC(ctx, line, cc)
		out, err := json.Marshal(resp)
		if err != nil {
			return err
		}
		out = append(out, '\n')
		if _, err := w.Write(out); err != nil {
			return err
		}
	}
	return sc.Err()
}

// ProcessJSONRPC executes a single MCP JSON-RPC 2.0 message through the full
// Tool Guard security pipeline.
func (g *Gateway) ProcessJSONRPC(ctx context.Context, raw []byte, cc callContext) (JSONRPCResponse, string) {
	var req JSONRPCRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return JSONRPCResponse{
			JSONRPC: "2.0",
			Error:   &JSONRPCError{Code: CodeParseError, Message: "invalid JSON-RPC payload"},
		}, ""
	}
	if req.JSONRPC != "2.0" || req.Method == "" {
		return JSONRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &JSONRPCError{Code: CodeInvalidRequest, Message: "invalid JSON-RPC 2.0 envelope"},
		}, ""
	}

	reqID := strings.TrimSpace(string(req.ID))
	if reqID == "" {
		reqID = "notification"
	}

	switch req.Method {
	case "initialize":
		return JSONRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": MCPProtocolVersion,
				"serverInfo": map[string]string{
					"name":    g.serverName,
					"version": g.serverVersion,
				},
				"capabilities": map[string]any{
					"tools": map[string]bool{"listChanged": false},
				},
			},
		}, ""

	case "tools/list":
		return g.handleToolsList(ctx, req, reqID, cc)

	case "tools/call":
		return g.handleToolsCall(ctx, req, reqID, cc)

	default:
		return JSONRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &JSONRPCError{Code: CodeMethodNotFound, Message: fmt.Sprintf("unsupported method %q", req.Method)},
		}, ""
	}
}

func (g *Gateway) handleToolsList(ctx context.Context, req JSONRPCRequest, reqID string, cc callContext) (JSONRPCResponse, string) {
	if g.upstream == nil {
		return g.denyWithAudit(req.ID, AuditEntry{
			RequestID: reqID,
			Method:    "tools/list",
			Subject:   cc.Subject,
			Decision:  DecisionDeny,
			Reason:    "upstream MCP server not configured",
		}, CodeInternalError, "upstream MCP server not configured")
	}

	tools, err := g.upstream.ListTools(ctx)
	if err != nil {
		return g.denyWithAudit(req.ID, AuditEntry{
			RequestID: reqID,
			Method:    "tools/list",
			Subject:   cc.Subject,
			Decision:  DecisionDeny,
			Reason:    fmt.Sprintf("upstream tools/list failed: %v", err),
		}, CodeInternalError, "upstream tools/list failed")
	}

	// Stage 2: Scan all tool descriptors for poisoning/injection/obfuscation BEFORE pinning.
	for _, t := range tools {
		scanRes := g.scanner.ScanToolDescriptor(t)
		if scanRes.Blocked {
			reason := fmt.Sprintf("tool %q quarantined by injection scanner: %s", t.Name, scanRes.Summary())
			return g.denyWithAudit(req.ID, AuditEntry{
				RequestID: reqID,
				Method:    "tools/list",
				ToolName:  t.Name,
				Subject:   cc.Subject,
				Decision:  DecisionDeny,
				Reason:    reason,
			}, CodeToolGuardDenied, reason)
		}
	}

	// Stage 3: Verify SHA-256 schema pins (blocks rug-pull mutations).
	if _, err := g.pins.VerifyToolsList(tools, g.autoPinFirstList, cc.Subject); err != nil {
		reason := fmt.Sprintf("schema pinning violation: %v", err)
		return g.denyWithAudit(req.ID, AuditEntry{
			RequestID: reqID,
			Method:    "tools/list",
			Subject:   cc.Subject,
			Decision:  DecisionDeny,
			Reason:    reason,
		}, CodeToolGuardDenied, reason)
	}

	// Stage 4: Write audit receipt (fail-closed if audit fails).
	rec, err := g.writeAudit(AuditEntry{
		RequestID: reqID,
		Method:    "tools/list",
		Subject:   cc.Subject,
		Decision:  DecisionAllow,
		Reason:    fmt.Sprintf("verified %d pinned tools", len(tools)),
	})
	if err != nil {
		return JSONRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &JSONRPCError{Code: CodeAuditFailure, Message: err.Error()},
		}, ""
	}

	return JSONRPCResponse{
		JSONRPC: "2.0",
		ID:      req.ID,
		Result:  map[string]any{"tools": tools},
	}, rec.ReceiptHash
}

type toolsCallParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments"`
}

func (g *Gateway) handleToolsCall(ctx context.Context, req JSONRPCRequest, reqID string, cc callContext) (JSONRPCResponse, string) {
	if g.upstream == nil {
		return g.denyWithAudit(req.ID, AuditEntry{
			RequestID: reqID,
			Method:    "tools/call",
			Subject:   cc.Subject,
			Decision:  DecisionDeny,
			Reason:    "upstream MCP server not configured",
		}, CodeInternalError, "upstream MCP server not configured")
	}

	var params toolsCallParams
	if err := json.Unmarshal(req.Params, &params); err != nil || params.Name == "" {
		return g.denyWithAudit(req.ID, AuditEntry{
			RequestID: reqID,
			Method:    "tools/call",
			Subject:   cc.Subject,
			Decision:  DecisionDeny,
			Reason:    "invalid tools/call params",
		}, CodeInvalidParams, "invalid tools/call params")
	}

	argsBytes := params.Arguments
	if len(bytes.TrimSpace(argsBytes)) == 0 {
		argsBytes = json.RawMessage(`{}`)
	}
	argsHash := SHA256Hex(argsBytes)

	// Stage 2: Verify live upstream tool descriptor against SHA-256 pin (blocks mid-session rug pulls).
	liveTools, err := g.upstream.ListTools(ctx)
	if err != nil {
		reason := fmt.Sprintf("unable to verify live tool schema before call: %v", err)
		return g.denyWithAudit(req.ID, AuditEntry{
			RequestID:  reqID,
			Method:     "tools/call",
			ToolName:   params.Name,
			Subject:    cc.Subject,
			Decision:   DecisionDeny,
			Reason:     reason,
			ArgsSHA256: argsHash,
		}, CodeToolGuardDenied, reason)
	}

	var matchedTool *ToolDescriptor
	for i := range liveTools {
		if liveTools[i].Name == params.Name {
			matchedTool = &liveTools[i]
			break
		}
	}
	if matchedTool == nil {
		reason := fmt.Sprintf("tool %q not advertised by upstream", params.Name)
		return g.denyWithAudit(req.ID, AuditEntry{
			RequestID:  reqID,
			Method:     "tools/call",
			ToolName:   params.Name,
			Subject:    cc.Subject,
			Decision:   DecisionDeny,
			Reason:     reason,
			ArgsSHA256: argsHash,
		}, CodeToolGuardDenied, reason)
	}

	pinRec, err := g.pins.VerifyTool(*matchedTool)
	if err != nil {
		reason := fmt.Sprintf("schema pin verification failed: %v", err)
		return g.denyWithAudit(req.ID, AuditEntry{
			RequestID:  reqID,
			Method:     "tools/call",
			ToolName:   params.Name,
			Subject:    cc.Subject,
			Decision:   DecisionDeny,
			Reason:     reason,
			ArgsSHA256: argsHash,
		}, CodeToolGuardDenied, reason)
	}

	// Stage 3: Deterministic prompt-injection / exfiltration / Unicode scan on descriptor & arguments.
	if descScan := g.scanner.ScanToolDescriptor(*matchedTool); descScan.Blocked {
		reason := fmt.Sprintf("tool descriptor quarantined: %s", descScan.Summary())
		return g.denyWithAudit(req.ID, AuditEntry{
			RequestID:    reqID,
			Method:       "tools/call",
			ToolName:     params.Name,
			Subject:      cc.Subject,
			Decision:     DecisionDeny,
			Reason:       reason,
			SchemaSHA256: pinRec.SHA256,
			ArgsSHA256:   argsHash,
		}, CodeToolGuardDenied, reason)
	}
	if argScan := g.scanner.ScanArguments(argsBytes); argScan.Blocked {
		reason := fmt.Sprintf("tool arguments quarantined: %s", argScan.Summary())
		return g.denyWithAudit(req.ID, AuditEntry{
			RequestID:    reqID,
			Method:       "tools/call",
			ToolName:     params.Name,
			Subject:      cc.Subject,
			Decision:     DecisionDeny,
			Reason:       reason,
			SchemaSHA256: pinRec.SHA256,
			ArgsSHA256:   argsHash,
		}, CodeToolGuardDenied, reason)
	}

	// Stage 4: Fail-closed policy evaluation (NEON-001 finite check, allowlist, scopes, irreversibility gate).
	polDec := g.policy.Evaluate(PolicyRequest{
		ToolName:      params.Name,
		Subject:       cc.Subject,
		Scopes:        cc.Scopes,
		Arguments:     argsBytes,
		HumanApproved: cc.HumanApproved,
	})
	if polDec.Decision != DecisionAllow {
		return g.denyWithAudit(req.ID, AuditEntry{
			RequestID:    reqID,
			Method:       "tools/call",
			ToolName:     params.Name,
			Subject:      cc.Subject,
			Decision:     DecisionDeny,
			Reason:       polDec.Reason,
			SchemaSHA256: pinRec.SHA256,
			ArgsSHA256:   argsHash,
		}, CodeToolGuardDenied, polDec.Reason)
	}

	// Stage 5: Commit hash-chained audit receipt BEFORE upstream dispatch (fail closed on write error).
	rec, err := g.writeAudit(AuditEntry{
		RequestID:    reqID,
		Method:       "tools/call",
		ToolName:     params.Name,
		Subject:      cc.Subject,
		Decision:     DecisionAllow,
		Reason:       polDec.Reason,
		SchemaSHA256: pinRec.SHA256,
		ArgsSHA256:   argsHash,
	})
	if err != nil {
		return JSONRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error: &JSONRPCError{
				Code:    CodeAuditFailure,
				Message: err.Error(),
				Data:    map[string]string{"decision": DecisionDeny},
			},
		}, ""
	}

	// Stage 6: Upstream dispatch.
	res, err := g.upstream.CallTool(ctx, params.Name, argsBytes)
	if err != nil {
		return JSONRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error: &JSONRPCError{
				Code:    CodeInternalError,
				Message: fmt.Sprintf("upstream tool execution failed: %v", err),
				Data:    map[string]string{"receipt_hash": rec.ReceiptHash},
			},
		}, rec.ReceiptHash
	}

	return JSONRPCResponse{
		JSONRPC: "2.0",
		ID:      req.ID,
		Result:  json.RawMessage(res),
	}, rec.ReceiptHash
}

func (g *Gateway) writeAudit(entry AuditEntry) (AuditReceipt, error) {
	if g.audit == nil {
		return AuditReceipt{}, fmt.Errorf("%w: audit logger not configured", ErrAuditWriteFailed)
	}
	return g.audit.Append(entry)
}

func (g *Gateway) denyWithAudit(id json.RawMessage, entry AuditEntry, code int, msg string) (JSONRPCResponse, string) {
	rec, err := g.writeAudit(entry)
	if err != nil {
		return JSONRPCResponse{
			JSONRPC: "2.0",
			ID:      id,
			Error: &JSONRPCError{
				Code:    CodeAuditFailure,
				Message: fmt.Sprintf("%s; %v", msg, err),
				Data:    map[string]string{"decision": DecisionDeny},
			},
		}, ""
	}
	return JSONRPCResponse{
		JSONRPC: "2.0",
		ID:      id,
		Error: &JSONRPCError{
			Code:    code,
			Message: msg,
			Data: map[string]string{
				"decision":     DecisionDeny,
				"receipt_hash": rec.ReceiptHash,
			},
		},
	}, rec.ReceiptHash
}
