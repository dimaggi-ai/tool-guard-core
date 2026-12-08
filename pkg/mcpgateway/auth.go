package mcpgateway

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
)

var (
	// ErrUnauthorized indicates missing, malformed, expired, or wrong-audience credentials.
	ErrUnauthorized = errors.New("unauthorized")
	// ErrInsufficientScope indicates valid authentication but missing required OAuth 2.1 scope.
	ErrInsufficientScope = errors.New("insufficient_scope")
)

// ProtectedResourceMetadata implements RFC 9728 OAuth 2.0 Protected Resource Metadata.
type ProtectedResourceMetadata struct {
	Resource               string   `json:"resource"`
	AuthorizationServers   []string `json:"authorization_servers"`
	ScopesSupported        []string `json:"scopes_supported,omitempty"`
	BearerMethodsSupported []string `json:"bearer_methods_supported,omitempty"`
	ResourceName           string   `json:"resource_name,omitempty"`
	ResourceDocumentation  string   `json:"resource_documentation,omitempty"`
}

// TokenClaims represents validated OAuth 2.1 bearer token claims.
type TokenClaims struct {
	Subject   string
	Issuer    string
	Audience  []string
	Scopes    []string
	ExpiresAt time.Time
	NotBefore time.Time
}

// HasScope reports whether the token carries the given scope.
func (c *TokenClaims) HasScope(scope string) bool {
	return slices.Contains(c.Scopes, scope)
}

// TokenVerifier validates an opaque or JWT bearer token and extracts its claims.
type TokenVerifier interface {
	Verify(ctx context.Context, token string) (*TokenClaims, error)
}

// StaticTokenVerifier is a thread-safe in-memory verifier suitable for offline
// tests and static token configurations.
type StaticTokenVerifier struct {
	mu     sync.RWMutex
	tokens map[string]TokenClaims
}

// NewStaticTokenVerifier creates a StaticTokenVerifier with optional initial tokens.
func NewStaticTokenVerifier(initial map[string]TokenClaims) *StaticTokenVerifier {
	m := make(map[string]TokenClaims, len(initial))
	for k, v := range initial {
		m[k] = v
	}
	return &StaticTokenVerifier{tokens: m}
}

// SetToken registers or updates a token's claims.
func (v *StaticTokenVerifier) SetToken(token string, claims TokenClaims) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.tokens[token] = claims
}

// Verify checks the presented bearer token using constant-time comparison.
func (v *StaticTokenVerifier) Verify(_ context.Context, token string) (*TokenClaims, error) {
	v.mu.RLock()
	defer v.mu.RUnlock()

	var matched *TokenClaims
	for k, claims := range v.tokens {
		if subtle.ConstantTimeCompare([]byte(k), []byte(token)) == 1 {
			cp := claims
			cp.Audience = slices.Clone(claims.Audience)
			cp.Scopes = slices.Clone(claims.Scopes)
			matched = &cp
		}
	}
	if matched == nil {
		return nil, fmt.Errorf("%w: unknown token", ErrUnauthorized)
	}
	return matched, nil
}

// HMACJWTVerifier verifies compact HS256 JWTs using only Go's standard library.
type HMACJWTVerifier struct {
	secret []byte
}

// NewHMACJWTVerifier constructs an HS256 JWT verifier.
func NewHMACJWTVerifier(secret []byte) *HMACJWTVerifier {
	cp := make([]byte, len(secret))
	copy(cp, secret)
	return &HMACJWTVerifier{secret: cp}
}

// SignHS256JWT signs a minimal HS256 JWT (helper for tests and local tooling).
func SignHS256JWT(secret []byte, claims TokenClaims) (string, error) {
	headerBytes, err := json.Marshal(map[string]string{
		"alg": "HS256",
		"typ": "JWT",
	})
	if err != nil {
		return "", err
	}

	payload := map[string]any{
		"sub":   claims.Subject,
		"iss":   claims.Issuer,
		"aud":   claims.Audience,
		"scope": strings.Join(claims.Scopes, " "),
	}
	if !claims.ExpiresAt.IsZero() {
		payload["exp"] = claims.ExpiresAt.Unix()
	}
	if !claims.NotBefore.IsZero() {
		payload["nbf"] = claims.NotBefore.Unix()
	}
	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}

	signingInput := base64.RawURLEncoding.EncodeToString(headerBytes) + "." + base64.RawURLEncoding.EncodeToString(payloadBytes)
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(signingInput))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return signingInput + "." + sig, nil
}

// Verify validates the HS256 signature and decodes standard JWT claims.
func (v *HMACJWTVerifier) Verify(_ context.Context, token string) (*TokenClaims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("%w: malformed JWT", ErrUnauthorized)
	}

	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, fmt.Errorf("%w: invalid JWT header encoding", ErrUnauthorized)
	}
	var header struct {
		Alg string `json:"alg"`
	}
	if err := json.Unmarshal(headerBytes, &header); err != nil || header.Alg != "HS256" {
		return nil, fmt.Errorf("%w: unsupported JWT alg", ErrUnauthorized)
	}

	signingInput := parts[0] + "." + parts[1]
	mac := hmac.New(sha256.New, v.secret)
	mac.Write([]byte(signingInput))
	expectedSig := mac.Sum(nil)

	gotSig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || !hmac.Equal(expectedSig, gotSig) {
		return nil, fmt.Errorf("%w: invalid JWT signature", ErrUnauthorized)
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("%w: invalid JWT payload encoding", ErrUnauthorized)
	}

	var raw map[string]any
	if err := json.Unmarshal(payloadBytes, &raw); err != nil {
		return nil, fmt.Errorf("%w: invalid JWT payload JSON", ErrUnauthorized)
	}

	claims := &TokenClaims{}
	if sub, ok := raw["sub"].(string); ok {
		claims.Subject = sub
	}
	if iss, ok := raw["iss"].(string); ok {
		claims.Issuer = iss
	}
	switch aud := raw["aud"].(type) {
	case string:
		if aud != "" {
			claims.Audience = []string{aud}
		}
	case []any:
		for _, a := range aud {
			if s, ok := a.(string); ok && s != "" {
				claims.Audience = append(claims.Audience, s)
			}
		}
	}
	if scopeStr, ok := raw["scope"].(string); ok {
		claims.Scopes = strings.Fields(scopeStr)
	} else if scpArr, ok := raw["scp"].([]any); ok {
		for _, s := range scpArr {
			if str, ok := s.(string); ok && str != "" {
				claims.Scopes = append(claims.Scopes, str)
			}
		}
	}
	if exp, ok := raw["exp"].(float64); ok {
		claims.ExpiresAt = time.Unix(int64(exp), 0).UTC()
	}
	if nbf, ok := raw["nbf"].(float64); ok {
		claims.NotBefore = time.Unix(int64(nbf), 0).UTC()
	}

	return claims, nil
}

// Authenticator enforces OAuth 2.1 Bearer authentication and serves RFC 9728
// Protected Resource Metadata.
type Authenticator struct {
	Metadata       ProtectedResourceMetadata
	MetadataURL    string
	RequiredScopes []string
	Verifier       TokenVerifier
	Now            func() time.Time
}

// NewAuthenticator creates an Authenticator with safe OAuth 2.1 defaults.
func NewAuthenticator(meta ProtectedResourceMetadata, metadataURL string, requiredScopes []string, verifier TokenVerifier) *Authenticator {
	if len(meta.BearerMethodsSupported) == 0 {
		meta.BearerMethodsSupported = []string{"header"}
	}
	if metadataURL == "" && meta.Resource != "" {
		metadataURL = strings.TrimRight(meta.Resource, "/") + "/.well-known/oauth-protected-resource"
	}
	return &Authenticator{
		Metadata:       meta,
		MetadataURL:    metadataURL,
		RequiredScopes: slices.Clone(requiredScopes),
		Verifier:       verifier,
		Now:            func() time.Time { return time.Now().UTC() },
	}
}

// MetadataHandler serves /.well-known/oauth-protected-resource per RFC 9728.
func (a *Authenticator) MetadataHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "public, max-age=300")
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodHead {
			return
		}
		_ = json.NewEncoder(w).Encode(a.Metadata)
	}
}

// AuthenticateRequest verifies the OAuth 2.1 Bearer token, audience, issuer,
// expiration, and required scopes.
func (a *Authenticator) AuthenticateRequest(r *http.Request) (*TokenClaims, error) {
	if a.Verifier == nil {
		return nil, fmt.Errorf("%w: token verifier not configured", ErrUnauthorized)
	}
	// OAuth 2.1 Section 5.2 forbids bearer tokens in URI query parameters.
	if r.URL != nil && r.URL.Query().Get("access_token") != "" {
		return nil, fmt.Errorf("%w: bearer token in query parameter is forbidden by OAuth 2.1", ErrUnauthorized)
	}

	authz := strings.TrimSpace(r.Header.Get("Authorization"))
	if authz == "" {
		return nil, fmt.Errorf("%w: missing Authorization header", ErrUnauthorized)
	}
	parts := strings.SplitN(authz, " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") || strings.TrimSpace(parts[1]) == "" {
		return nil, fmt.Errorf("%w: expected Bearer token", ErrUnauthorized)
	}
	token := strings.TrimSpace(parts[1])

	claims, err := a.Verifier.Verify(r.Context(), token)
	if err != nil || claims == nil {
		return nil, fmt.Errorf("%w: token verification failed", ErrUnauthorized)
	}

	now := a.Now()
	if !claims.ExpiresAt.IsZero() && !now.Before(claims.ExpiresAt) {
		return nil, fmt.Errorf("%w: token expired", ErrUnauthorized)
	}
	if !claims.NotBefore.IsZero() && now.Before(claims.NotBefore) {
		return nil, fmt.Errorf("%w: token not yet valid", ErrUnauthorized)
	}

	// RFC 8707 / MCP OAuth 2.1 resource indicator audience binding.
	if a.Metadata.Resource != "" && !slices.Contains(claims.Audience, a.Metadata.Resource) {
		return nil, fmt.Errorf("%w: token audience mismatch for resource %s", ErrUnauthorized, a.Metadata.Resource)
	}

	// Verify issuer against declared authorization servers if configured.
	if len(a.Metadata.AuthorizationServers) > 0 && !slices.Contains(a.Metadata.AuthorizationServers, claims.Issuer) {
		return nil, fmt.Errorf("%w: token issuer %q not trusted", ErrUnauthorized, claims.Issuer)
	}

	for _, reqScope := range a.RequiredScopes {
		if !claims.HasScope(reqScope) {
			return nil, fmt.Errorf("%w: missing scope %q", ErrInsufficientScope, reqScope)
		}
	}

	return claims, nil
}

// WriteUnauthorized writes an HTTP 401 response with the RFC 9728 WWW-Authenticate header.
func (a *Authenticator) WriteUnauthorized(w http.ResponseWriter, errDesc string) {
	headerVal := fmt.Sprintf(`Bearer resource_metadata="%s"`, a.MetadataURL)
	if errDesc != "" {
		sanitized := strings.ReplaceAll(errDesc, `"`, `'`)
		headerVal += fmt.Sprintf(`, error="invalid_token", error_description="%s"`, sanitized)
	}
	w.Header().Set("WWW-Authenticate", headerVal)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusUnauthorized)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error":             "unauthorized",
		"error_description": errDesc,
		"resource_metadata": a.MetadataURL,
	})
}

// WriteInsufficientScope writes an HTTP 403 response with RFC 9728 + RFC 6750 scope challenge.
func (a *Authenticator) WriteInsufficientScope(w http.ResponseWriter, required []string) {
	scopeStr := strings.Join(required, " ")
	headerVal := fmt.Sprintf(`Bearer resource_metadata="%s", error="insufficient_scope", scope="%s"`, a.MetadataURL, scopeStr)
	w.Header().Set("WWW-Authenticate", headerVal)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusForbidden)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error":             "insufficient_scope",
		"scope":             scopeStr,
		"resource_metadata": a.MetadataURL,
	})
}
