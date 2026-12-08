package engine

import (
	"bytes"
	"encoding/json"

	"github.com/dimaggi-ai/tool-guard-core/pkg/domain"
)

// decodeObject decodes a JSON object into a field map with float64 numbers.
//
// json.Unmarshal fails on a number outside the float64 range, such as 1e999.
// Dropping the object then hides every other field from the rules and from
// the protected-path check, so one such number in an unused parameter would
// let a denied call pass. Such a number is kept as a json.Number instead. It
// does not convert to float64, so an ordering rule on it fires.
func decodeObject(raw json.RawMessage) (map[string]interface{}, error) {
	var m map[string]interface{}
	err := json.Unmarshal(raw, &m)
	if err == nil {
		return m, nil
	}
	if !json.Valid(raw) {
		return nil, err
	}
	m = nil
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&m); err != nil {
		return nil, err
	}
	for k, v := range m {
		m[k] = floatNumbers(v)
	}
	return m, nil
}

// floatNumbers replaces each json.Number in v that fits a float64.
func floatNumbers(v interface{}) interface{} {
	switch t := v.(type) {
	case json.Number:
		if f, err := t.Float64(); err == nil {
			return f
		}
	case map[string]interface{}:
		for k, e := range t {
			t[k] = floatNumbers(e)
		}
	case []interface{}:
		for i, e := range t {
			t[i] = floatNumbers(e)
		}
	}
	return v
}

// floorEnvelope returns env for the frozen floor (internal/mainfloor). The
// floor decodes parameters with json.Unmarshal and reads a call that holds a
// number outside the float64 range as a call without parameters. It gets a
// copy of env with 0 for each such number. The value stays a number, because
// the floor would read a string in "command" as the command text.
func floorEnvelope(env *domain.ActionEnvelope) *domain.ActionEnvelope {
	var m map[string]interface{}
	if len(env.Parameters) == 0 || json.Unmarshal(env.Parameters, &m) == nil {
		return env
	}
	m, err := decodeObject(env.Parameters)
	if err != nil {
		return env
	}
	encoded, err := json.Marshal(zeroNumbers(m))
	if err != nil {
		return env
	}
	out := *env
	out.Parameters = encoded
	return &out
}

// zeroNumbers replaces each json.Number in v with 0. After
// decodeObject, only the numbers that do not fit a float64 are json.Number.
func zeroNumbers(v interface{}) interface{} {
	switch t := v.(type) {
	case json.Number:
		return float64(0)
	case map[string]interface{}:
		for k, e := range t {
			t[k] = zeroNumbers(e)
		}
	case []interface{}:
		for i, e := range t {
			t[i] = zeroNumbers(e)
		}
	}
	return v
}
