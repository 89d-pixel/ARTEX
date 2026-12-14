package runtimeexp

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestFixtureTemplatesStrictSelectorsAndValues(t *testing.T) {
	target := Catalog()["local_display_branch"]
	script, err := Script(target, json.RawMessage("true"))
	if err != nil || !strings.Contains(string(script), ".overload.apply") {
		t.Fatal(err)
	}
	for _, raw := range []string{"null", "1", "\"true\"", "{}", "[]", "true;alert(1)"} {
		if _, err := Script(target, json.RawMessage(raw)); err == nil {
			t.Fatal("accepted boolean", raw)
		}
	}
	integer := Catalog()["score_event"]
	for _, raw := range []string{"2147483648", "-2147483649", "1.2", "null", "\"1\"", "1e2"} {
		if _, err := Script(integer, json.RawMessage(raw)); err == nil {
			t.Fatal("accepted int32", raw)
		}
	}
	for _, raw := range []string{"-2147483648", "2147483647", "0"} {
		if _, err := Script(integer, json.RawMessage(raw)); err != nil {
			t.Fatal(raw, err)
		}
	}
	for _, mutate := range []func(*Target){func(t *Target) { t.Class += ".*" }, func(t *Target) { t.Method = "<init>" }, func(t *Target) { t.Signature = "(I)Z" }, func(t *Target) { t.Class += "${x}" }, func(t *Target) { t.Method += "*/" }, func(t *Target) { t.Arguments = []string{"int"} }} {
		bad := target
		mutate(&bad)
		if _, err := Script(bad, json.RawMessage("true")); err == nil {
			t.Fatal("selector accepted", bad)
		}
	}
	native := Catalog()["native_score"]
	native.ABI = "arm64-v8a"
	native.ModuleSHA256 = strings.Repeat("a", 64)
	if err := ValidateTarget(native); err != nil {
		t.Fatal(err)
	}
	native.RVA = "0x10"
	if ValidateTarget(native) == nil {
		t.Fatal("symbol and RVA accepted")
	}
	native.Symbol = ""
	native.ExecutableStart = 16
	native.ExecutableEnd = 32
	if err := ValidateTarget(native); err != nil {
		t.Fatal(err)
	}
	for _, rva := range []string{"0xfffffffffffffffff", "0x20", "0x0", "-1", "0x10;eval()"} {
		bad := native
		bad.RVA = rva
		if ValidateTarget(bad) == nil {
			t.Fatal("bad RVA", rva)
		}
	}
	if len(RegisteredScript("score_plus_25_v1")) == 0 || RegisteredScript("custom") != nil {
		t.Fatal("script registry")
	}
}
