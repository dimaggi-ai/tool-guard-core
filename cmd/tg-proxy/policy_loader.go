package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"

	"github.com/dimaggi-ai/tool-guard-core/pkg/domain"
	"github.com/dimaggi-ai/tool-guard-core/pkg/engine"
	"github.com/dimaggi-ai/tool-guard-core/pkg/policyload"
)

const (
	proxyJudgeKeySuffix = ".judge-key"
	proxyJudgeKeyLabel  = "tool-guard judge input key v1\x00"
	proxyJudgeKeyBytes  = 32
)

// ── policy loading ─────────────────────────────────────────────────────────
// Reads YAML files from policyDir, validates them via engine.ValidatePolicy
// (which refuses empty conditions, bad regex, type-mismatched operators,
// and over-deep glob patterns), and atomically swaps the policy set together
// with its hash and its evaluator.

func (p *proxy) reload() error {
	entries, err := os.ReadDir(p.policyDir)
	if err != nil {
		return fmt.Errorf("read policy dir: %w", err)
	}
	loaded := make([]domain.Policy, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if !(strings.HasSuffix(name, ".yaml") || strings.HasSuffix(name, ".yml")) {
			continue
		}
		full := filepath.Join(p.policyDir, name)
		pol, err := policyload.Load(full)
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		if err := engine.ValidatePolicy(&pol); err != nil {
			return fmt.Errorf("%s: validate: %w", name, err)
		}
		loaded = append(loaded, pol)
	}
	if err := engine.ValidatePolicySet(loaded); err != nil {
		return fmt.Errorf("validate policy set: %w", err)
	}
	// Pre-warm the regex compile cache so the first /evaluate call
	// for any newly-loaded policy doesn't pay compile latency. This
	// also surfaces a regex that ValidatePolicy accepted but Go's
	// regexp.Compile would have rejected (shouldn't happen — they
	// share the same engine — but defence in depth).
	engine.PrewarmRegexCache(loaded)
	policySetHash, err := policyload.PolicySetHash(loaded)
	if err != nil {
		return fmt.Errorf("hash loaded policy set: %w", err)
	}

	var judgeKey []byte
	if p.auditPath != "" {
		if secret, kerr := loadOrCreateProxyJudgeSecret(p.auditPath); kerr != nil {
			log.Printf("tg-proxy: judge input key unavailable, judge records carry no input hash: %v", kerr)
		} else {
			judgeKey = deriveProxyJudgeInputKey(secret, policySetHash)
		}
	}

	// The key belongs to this policy set, so an evaluation in progress keeps
	// the evaluator of the set it started with.
	p.mu.Lock()
	p.policies = loaded
	p.policySetHash = policySetHash
	p.eval = engine.NewEvaluatorWithJudgeKey(judgeKey)
	p.mu.Unlock()
	p.loadCount.Add(1)
	return nil
}

func (p *proxy) policyCount() int {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return len(p.policies)
}

func loadOrCreateProxyJudgeSecret(auditLog string) ([]byte, error) {
	path := auditLog + proxyJudgeKeySuffix
	if secret, err := readProxyJudgeSecret(path); err == nil {
		return secret, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("judge key dir: %w", err)
		}
	}
	secret := make([]byte, proxyJudgeKeyBytes)
	if _, err := rand.Read(secret); err != nil {
		return nil, fmt.Errorf("judge key: %w", err)
	}
	tmp, err := os.CreateTemp(dir, filepath.Base(path)+".tmp*")
	if err != nil {
		return nil, fmt.Errorf("judge key: %w", err)
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return nil, fmt.Errorf("judge key: %w", err)
	}
	if _, err := tmp.WriteString(hex.EncodeToString(secret) + "\n"); err != nil {
		tmp.Close()
		return nil, fmt.Errorf("judge key: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return nil, fmt.Errorf("judge key: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return nil, fmt.Errorf("judge key: %w", err)
	}
	if err := os.Link(tmp.Name(), path); err != nil {
		if errors.Is(err, os.ErrExist) {
			return readProxyJudgeSecret(path)
		}
		return nil, fmt.Errorf("judge key: %w", err)
	}
	return secret, nil
}

func readProxyJudgeSecret(path string) ([]byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	secret, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(secret) != proxyJudgeKeyBytes {
		return nil, fmt.Errorf("judge key %s: want %d bytes as hex", path, proxyJudgeKeyBytes)
	}
	return secret, nil
}

func deriveProxyJudgeInputKey(secret []byte, policySetHash string) []byte {
	if len(secret) == 0 {
		return nil
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(proxyJudgeKeyLabel))
	mac.Write([]byte(policySetHash))
	return mac.Sum(nil)
}
