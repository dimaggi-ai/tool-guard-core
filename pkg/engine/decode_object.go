package engine

import (
	"bytes"
	"encoding/json"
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
