package engine

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"sync"
	"time"

	"github.com/dimaggi-ai/tool-guard-core/pkg/domain"
	"github.com/dimaggi-ai/tool-guard-core/pkg/llmguard"
)

// judgeCollectorKey holds, in the field map of one rule evaluation, the
// collector that receives the record of every llm_classify judge call the
// rule makes. The NUL byte keeps it out of the dotted field names a policy
// writes.
const judgeCollectorKey = "\x00judge_collector"

// judgeCollector gathers the judge records of one rule evaluation and holds
// the key for their input hashes.
type judgeCollector struct {
	key     *judgeInputKey
	records []domain.JudgeRecord
}

func addJudgeRecord(fields map[string]interface{}, rec domain.JudgeRecord) {
	if c, ok := fields[judgeCollectorKey].(*judgeCollector); ok && c != nil {
		c.records = append(c.records, rec)
	}
}

// Keyed hash of the judged input.
//
// The audit chain is long lived and may leave the machine (evidence packs,
// Enterprise ingestion). A judged input can hold source code or a secret,
// and a short command is easy to recover from its plain SHA-256 by
// guessing. The chain therefore holds HMAC-SHA256(key, input) and the id
// of the key, never the input. Whoever holds the key can test a guess;
// whoever holds only the chain cannot.
type judgeInputKey struct {
	key []byte // empty: no hash
	id  string
}

func newJudgeInputKey(key []byte) *judgeInputKey {
	if len(key) == 0 {
		return &judgeInputKey{}
	}
	return &judgeInputKey{key: append([]byte(nil), key...), id: JudgeInputKeyID(key)}
}

// hash returns the keyed hash of a judged input and the id of the key.
func (k *judgeInputKey) hash(prompt, imageURL string) (string, string) {
	if k == nil || len(k.key) == 0 {
		return "", ""
	}
	return JudgeInputHMAC(k.key, prompt, imageURL), k.id
}

var (
	judgeKeyMu sync.RWMutex
	judgeKey   *judgeInputKey
)

// processJudgeKey returns the key set with SetJudgeInputKey.
func processJudgeKey() *judgeInputKey {
	judgeKeyMu.RLock()
	defer judgeKeyMu.RUnlock()
	return judgeKey
}

// judgeKeyIDLabel separates the key id from any other hash of the key.
const judgeKeyIDLabel = "tool-guard judge input key id v1\x00"

// SetJudgeInputKey sets the key for InputHMAC in the judge records of every
// evaluator made with NewEvaluator. A nil or empty key turns the hash off:
// records then carry no input hash. The caller derives the key (tg hook
// derives it from a secret kept next to its audit log and the policy-set hash;
// see docs/audit-export.md). A process that reloads policies while it
// evaluates uses NewEvaluatorWithJudgeKey instead.
func SetJudgeInputKey(key []byte) {
	k := newJudgeInputKey(key)
	judgeKeyMu.Lock()
	defer judgeKeyMu.Unlock()
	judgeKey = k
}

// JudgeInputKeyID is the public id of a judge input key: the first 16 hex
// digits of SHA-256 over a fixed label and the key. It names the key in
// each record so an operator knows which key to test a record against,
// without revealing the key.
func JudgeInputKeyID(key []byte) string {
	sum := sha256.Sum256(append([]byte(judgeKeyIDLabel), key...))
	return hex.EncodeToString(sum[:8])
}

// JudgeInputHMAC is the keyed hash recorded for a judged input: HMAC-SHA256
// over the length-prefixed text and the length-prefixed image URL, written
// "hmac-sha256:<64 hex>". An operator who holds the key can recompute it
// for a candidate input.
func JudgeInputHMAC(key []byte, prompt, imageURL string) string {
	mac := hmac.New(sha256.New, key)
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], uint64(len(prompt)))
	mac.Write(n[:])
	mac.Write([]byte(prompt))
	binary.BigEndian.PutUint64(n[:], uint64(len(imageURL)))
	mac.Write(n[:])
	mac.Write([]byte(imageURL))
	return "hmac-sha256:" + hex.EncodeToString(mac.Sum(nil))
}

// Template versions for paths that do not send a prompt of their own.
const (
	judgeTemplateHook = "llm_classify_hook"
	judgeTemplateNone = "none"
)

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// judgeCall is the part of a judge record known before the call.
type judgeCall struct {
	backend, model, templateVer, templateSHA string
	inputHMAC, keyID                         string
	start                                    time.Time
}

func newJudgeCall(fields map[string]interface{}, backend, model, prompt, imageURL string) *judgeCall {
	var key *judgeInputKey
	if c, ok := fields[judgeCollectorKey].(*judgeCollector); ok && c != nil {
		key = c.key
	}
	h, id := key.hash(prompt, imageURL)
	return &judgeCall{backend: backend, model: model, templateVer: judgeTemplateNone, inputHMAC: h, keyID: id, start: time.Now()}
}

func (c *judgeCall) template(version, text string) {
	c.templateVer = version
	c.templateSHA = ""
	if text != "" {
		c.templateSHA = sha256Hex(text)
	}
}

func (c *judgeCall) record(status, verdict, category string, confidence float64, errClass string, fired bool) domain.JudgeRecord {
	return domain.JudgeRecord{
		Backend:           c.backend,
		Status:            status,
		Verdict:           verdict,
		Category:          category,
		Confidence:        confidence,
		Model:             c.model,
		PromptTemplateVer: c.templateVer,
		PromptSHA256:      c.templateSHA,
		LatencyMs:         time.Since(c.start).Milliseconds(),
		ErrClass:          errClass,
		InputHMAC:         c.inputHMAC,
		InputKeyID:        c.keyID,
		Fired:             fired,
	}
}

// failed is the record of a call that produced no answer. The rule fires:
// llm_classify fails closed.
func (c *judgeCall) failed(status, errClass string) domain.JudgeRecord {
	return c.record(status, domain.JudgeVerdictNone, "", 0, errClass, true)
}

// judgeRecordFor maps a classifier outcome to its judge record. It mirrors
// interpretClassifyResult, which decides whether the rule fires: every
// outcome other than an ok safe verdict fires.
func (c *judgeCall) judgeRecordFor(res *llmguard.ClassifyResult, err error) domain.JudgeRecord {
	if err != nil {
		status, class := llmguard.FailureKind(err)
		return c.failed(status, class)
	}
	if res == nil {
		return c.failed(domain.JudgeStatusMalformed, "nil_result")
	}
	label := res.Label
	if label == "" {
		label = res.Category
	}
	switch res.Category {
	case "safe":
		return c.record(domain.JudgeStatusOK, domain.JudgeVerdictSafe, "safe", res.Confidence, "", false)
	case "model_refused":
		if res.Label == "" {
			// Empty answer: the model's own filter declined the text.
			return c.failed(domain.JudgeStatusRefused, "model_refused")
		}
		return c.record(domain.JudgeStatusOK, domain.JudgeVerdictForbidden, "model_refused", res.Confidence, "", true)
	case "unknown_label":
		return c.failed(domain.JudgeStatusMalformed, "unknown_label")
	case "error":
		return c.failed(domain.JudgeStatusMalformed, "error_category")
	case "ambiguous":
		// The judge answered, below the confidence floor. No verdict; the
		// rule fails closed. The label it gave is kept for error analysis.
		if label == "ambiguous" {
			label = ""
		}
		return c.record(domain.JudgeStatusOK, domain.JudgeVerdictNone, label, res.Confidence, "below_confidence_floor", true)
	default:
		return c.record(domain.JudgeStatusOK, domain.JudgeVerdictForbidden, res.Category, res.Confidence, "", true)
	}
}
