package runtimeexp

import _ "embed"

//go:embed scripts/score_plus_25_v1.js
var scoreScript []byte

func RegisteredScript(id string) []byte {
	if id != "score_plus_25_v1" {
		return nil
	}
	return append([]byte(nil), scoreScript...)
}
