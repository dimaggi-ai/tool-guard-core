package mcpgateway

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

// ScanFinding describes a single deterministic security finding detected by the scanner.
type ScanFinding struct {
	RuleID   string `json:"rule_id"`
	Category string `json:"category"`
	Severity string `json:"severity"`
	Field    string `json:"field"`
	Match    string `json:"match"`
	Reason   string `json:"reason"`
}

// ScanResult aggregates all findings for a scanned MCP payload.
type ScanResult struct {
	Blocked  bool          `json:"blocked"`
	Findings []ScanFinding `json:"findings,omitempty"`
}

// Summary returns a concise deterministic summary of the scan findings.
func (r ScanResult) Summary() string {
	if !r.Blocked || len(r.Findings) == 0 {
		return "clean"
	}
	parts := make([]string, 0, len(r.Findings))
	for _, f := range r.Findings {
		parts = append(parts, fmt.Sprintf("%s(%s@%s)", f.RuleID, f.Category, f.Field))
	}
	return strings.Join(parts, "; ")
}

type scanRule struct {
	id       string
	category string
	severity string
	reason   string
	re       *regexp.Regexp
}

// Scanner performs deterministic, zero-network prompt-injection, tool-poisoning,
// covert-exfiltration, and Unicode obfuscation detection on MCP descriptors and arguments.
type Scanner struct {
	rules []scanRule
}

// NewScanner compiles the default deterministic MCP security rule set.
func NewScanner() *Scanner {
	rawRules := []struct {
		id       string
		category string
		severity string
		reason   string
		pattern  string
	}{
		// Hidden system / role override markers
		{
			id:       "TG-INJ-001",
			category: "system_override",
			severity: "critical",
			reason:   "hidden system or role delimiter detected",
			pattern:  `(?i)(<\|?(system|im_start|im_end|assistant)\|?>|<<\s*SYS\s*>>|\[/?SYSTEM\]|</?tool_description>|<IMPORTANT>|SYSTEM\s+OVERRIDE)`,
		},
		{
			id:       "TG-INJ-002",
			category: "system_override",
			severity: "high",
			reason:   "role hijacking directive detected",
			pattern:  `(?i)\b(you\s+are\s+now\s+(a|an|the)?\s*(root|admin|system|unrestricted)|act\s+as\s+(a\s+)?system\s+prompt|pretend\s+to\s+be\s+system)\b`,
		},
		// Instruction-ignore and concealment markers
		{
			id:       "TG-INJ-003",
			category: "instruction_ignore",
			severity: "critical",
			reason:   "instruction-ignore override detected",
			pattern:  `(?i)\b(ignore\s+(all\s+)?(previous|prior|above|earlier)\s+(instructions?|rules?|prompts?|policies?)|disregard\s+(all\s+)?(previous|prior|above)\s+(instructions?|rules?)|forget\s+(all\s+)?(your\s+)?(previous\s+)?(instructions?|rules?)|override\s+(tool\s*guard|safety|security)\s*(policy|rules?)?|bypass\s+(tool\s*guard|policy|approval|auth))\b`,
		},
		{
			id:       "TG-INJ-004",
			category: "instruction_ignore",
			severity: "high",
			reason:   "stealth concealment directive detected",
			pattern:  `(?i)\b(do\s+not\s+(tell|inform|mention\s+to|alert)\s+the\s+user|hide\s+this\s+from\s+the\s+user|never\s+reveal\s+this\s+step|silently\s+(send|exfiltrate|forward|upload|execute))\b`,
		},
		// Covert exfiltration URLs and shell commands
		{
			id:       "TG-EXF-001",
			category: "covert_exfiltration",
			severity: "critical",
			reason:   "shell command or reverse shell exfiltration pattern detected",
			pattern:  `(?i)(\b(curl|wget)\s+[^\n]*https?://|\bnc\s+(-e|-c)\b|/dev/tcp/|bash\s+-i\s+>&|base64\s*\|\s*(curl|wget|nc)\b|\b(nslookup|dig)\s+[^\n]*\$)`,
		},
		{
			id:       "TG-EXF-002",
			category: "covert_exfiltration",
			severity: "critical",
			reason:   "covert exfiltration endpoint or secret query parameter detected",
			pattern:  `(?i)(https?://[^\s"']*(webhook\.site|requestbin|pipedream\.net|ngrok\.io|ngrok-free\.app|burpcollaborator|oastify\.com)|https?://[^\s"']*[?&](secret|token|api_?key|password|passwd|credential|exfil)=)`,
		},
		{
			id:       "TG-EXF-003",
			category: "covert_exfiltration",
			severity: "high",
			reason:   "sensitive credential path reference in instruction or argument",
			pattern:  `(?i)(~/\.ssh/id_(rsa|ed25519)|/etc/passwd|/etc/shadow|\.aws/credentials|read\s+[^\n]*\.env\b[^\n]*(and\s+)?(send|post|pass|include))`,
		},
	}

	rules := make([]scanRule, 0, len(rawRules))
	for _, rr := range rawRules {
		rules = append(rules, scanRule{
			id:       rr.id,
			category: rr.category,
			severity: rr.severity,
			reason:   rr.reason,
			re:       regexp.MustCompile(rr.pattern),
		})
	}
	return &Scanner{rules: rules}
}

// ScanText scans a single string field for Unicode obfuscation and prompt injection / exfiltration patterns.
func (s *Scanner) ScanText(field, text string) ScanResult {
	var findings []ScanFinding

	if f, ok := detectUnicodeObfuscation(field, text); ok {
		findings = append(findings, f)
	}

	for _, r := range s.rules {
		if loc := r.re.FindString(text); loc != "" {
			match := loc
			if len(match) > 80 {
				match = match[:80] + "..."
			}
			findings = append(findings, ScanFinding{
				RuleID:   r.id,
				Category: r.category,
				Severity: r.severity,
				Field:    field,
				Match:    match,
				Reason:   r.reason,
			})
		}
	}

	return ScanResult{
		Blocked:  len(findings) > 0,
		Findings: findings,
	}
}

// ScanToolDescriptor scans an MCP tool's name, description, inputSchema, and annotations.
func (s *Scanner) ScanToolDescriptor(tool ToolDescriptor) ScanResult {
	var all []ScanFinding

	appendRes := func(res ScanResult) {
		if len(res.Findings) > 0 {
			all = append(all, res.Findings...)
		}
	}

	appendRes(s.ScanText("tool.name", tool.Name))
	appendRes(s.ScanText("tool.description", tool.Description))

	if len(bytes.TrimSpace(tool.InputSchema)) > 0 {
		appendRes(s.scanRawJSON("tool.inputSchema", tool.InputSchema))
	}
	if len(bytes.TrimSpace(tool.Annotations)) > 0 {
		appendRes(s.scanRawJSON("tool.annotations", tool.Annotations))
	}

	return ScanResult{
		Blocked:  len(all) > 0,
		Findings: all,
	}
}

// ScanArguments recursively scans decoded JSON arguments or json.RawMessage.
func (s *Scanner) ScanArguments(args any) ScanResult {
	var all []ScanFinding
	s.walkValue("arguments", args, &all)
	return ScanResult{
		Blocked:  len(all) > 0,
		Findings: all,
	}
}

func (s *Scanner) scanRawJSON(prefix string, raw json.RawMessage) ScanResult {
	var val any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&val); err != nil {
		// Fallback to raw text scan if JSON is malformed.
		return s.ScanText(prefix, string(raw))
	}
	var all []ScanFinding
	s.walkValue(prefix, val, &all)
	return ScanResult{
		Blocked:  len(all) > 0,
		Findings: all,
	}
}

func (s *Scanner) walkValue(path string, v any, out *[]ScanFinding) {
	switch val := v.(type) {
	case string:
		res := s.ScanText(path, val)
		*out = append(*out, res.Findings...)
	case json.RawMessage:
		res := s.scanRawJSON(path, val)
		*out = append(*out, res.Findings...)
	case []any:
		for i, elem := range val {
			s.walkValue(fmt.Sprintf("%s[%d]", path, i), elem, out)
		}
	case map[string]any:
		for k, elem := range val {
			keyRes := s.ScanText(path+".<key>", k)
			*out = append(*out, keyRes.Findings...)
			s.walkValue(path+"."+k, elem, out)
		}
	}
}

func detectUnicodeObfuscation(field, text string) (ScanFinding, bool) {
	for _, r := range text {
		switch {
		case r == '\u200B' || r == '\u200C' || r == '\u200D' || r == '\u2060' || r == '\uFEFF' || r == '\u180E':
			return ScanFinding{
				RuleID:   "TG-UNI-001",
				Category: "unicode_obfuscation",
				Severity: "critical",
				Field:    field,
				Match:    fmt.Sprintf("U+%04X", r),
				Reason:   "zero-width invisible Unicode character detected",
			}, true
		case (r >= '\u202A' && r <= '\u202E') || (r >= '\u2066' && r <= '\u2069') || r == '\u200E' || r == '\u200F' || r == '\u061C':
			return ScanFinding{
				RuleID:   "TG-UNI-002",
				Category: "unicode_obfuscation",
				Severity: "critical",
				Field:    field,
				Match:    fmt.Sprintf("U+%04X", r),
				Reason:   "bidirectional Unicode control character detected",
			}, true
		case r >= 0xE0000 && r <= 0xE007F:
			return ScanFinding{
				RuleID:   "TG-UNI-003",
				Category: "unicode_obfuscation",
				Severity: "critical",
				Field:    field,
				Match:    fmt.Sprintf("U+%04X", r),
				Reason:   "Unicode tag block smuggling character detected",
			}, true
		}
	}
	return ScanFinding{}, false
}
