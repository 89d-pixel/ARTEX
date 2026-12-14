// Package runtimeexp contains the fixed, owned-fixture experiment contract.
// It has no device or network executor.
package runtimeexp

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
)

const Package = "io.artex.revlab.fixture"
const MaxScript = 64 << 10

var DigestPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
var IDPattern = regexp.MustCompile(`^[a-z][a-z0-9-]{2,95}$`)
var javaPart = regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$]*$`)
var nativeSymbol = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

func SHA(data []byte) string { sum := sha256.Sum256(data); return hex.EncodeToString(sum[:]) }
func JSONSHA(v any) string   { b, _ := json.Marshal(v); return SHA(b) }

type Target struct {
	Key             string   `json:"key"`
	Kind            string   `json:"kind"`
	Class           string   `json:"class,omitempty"`
	Method          string   `json:"method,omitempty"`
	Arguments       []string `json:"arguments"`
	ReturnType      string   `json:"return_type"`
	Signature       string   `json:"signature"`
	Module          string   `json:"module,omitempty"`
	Symbol          string   `json:"symbol,omitempty"`
	RVA             string   `json:"rva,omitempty"`
	ABI             string   `json:"abi,omitempty"`
	ModuleSHA256    string   `json:"module_sha256,omitempty"`
	ExecutableStart uint64   `json:"executable_start,omitempty"`
	ExecutableEnd   uint64   `json:"executable_end,omitempty"`
}

func Catalog() map[string]Target {
	return map[string]Target{
		"local_display_branch": {Key: "local_display_branch", Kind: "java", Class: Package + ".FixtureEntitlement", Method: "currentState", Arguments: []string{}, ReturnType: "boolean", Signature: "()Z"},
		"branch_result":        {Key: "branch_result", Kind: "java", Class: Package + ".FixtureBranch", Method: "resultCode", Arguments: []string{"int"}, ReturnType: "int32", Signature: "(I)I"},
		"score_delta_java":     {Key: "score_delta_java", Kind: "java", Class: Package + ".FixtureNative", Method: "scoreDelta", Arguments: []string{"int"}, ReturnType: "int32", Signature: "(I)I"},
		"score_event":          {Key: "score_event", Kind: "java", Class: Package + ".FixtureScore", Method: "applyEvent", Arguments: []string{"int", "int"}, ReturnType: "int32", Signature: "(II)I"},
		"native_score":         {Key: "native_score", Kind: "native", Module: "libfixturelogic.so", Symbol: "Java_io_artex_revlab_fixture_FixtureNative_scoreDelta", Arguments: []string{"pointer", "pointer", "int"}, ReturnType: "int32", Signature: "JNI jint(JNIEnv*,jclass,jint)"},
	}
}
func ValidateTarget(t Target) error {
	bad := errors.New("target does not match the fixed fixture selector")
	c, ok := Catalog()[t.Key]
	if !ok || c.Kind != t.Kind || c.ReturnType != t.ReturnType || c.Signature != t.Signature || JSONSHA(c.Arguments) != JSONSHA(t.Arguments) {
		return bad
	}
	for _, v := range []string{t.Class, t.Method, t.Module, t.Symbol, t.RVA, t.ABI, t.Signature} {
		if strings.ContainsAny(v, "`\r\n\x00") || strings.Contains(v, "${") || strings.Contains(v, "*/") {
			return bad
		}
	}
	if t.Kind == "java" {
		if t.Class != c.Class || t.Method != c.Method || t.Module != "" || t.Symbol != "" || t.RVA != "" {
			return bad
		}
		for _, part := range strings.Split(t.Class, ".") {
			if !javaPart.MatchString(part) {
				return bad
			}
		}
		if !javaPart.MatchString(t.Method) {
			return bad
		}
		return nil
	}
	if t.Module != c.Module || !DigestPattern.MatchString(t.ModuleSHA256) || (t.ABI != "arm64-v8a" && t.ABI != "x86_64") || t.Class != "" || t.Method != "" {
		return bad
	}
	if (t.Symbol == "") == (t.RVA == "") {
		return bad
	}
	if t.Symbol != "" {
		if t.Symbol != c.Symbol || !nativeSymbol.MatchString(t.Symbol) {
			return bad
		}
	} else {
		if !strings.HasPrefix(t.RVA, "0x") {
			return bad
		}
		n, err := strconv.ParseUint(t.RVA[2:], 16, 64)
		if err != nil || t.ExecutableEnd <= t.ExecutableStart || n < t.ExecutableStart || n >= t.ExecutableEnd {
			return bad
		}
	}
	return nil
}
func Value(kind string, raw json.RawMessage) (any, error) {
	if kind == "boolean" {
		var b bool
		if string(raw) != "true" && string(raw) != "false" {
			return nil, errors.New("boolean value required")
		}
		_ = json.Unmarshal(raw, &b)
		return b, nil
	}
	if kind == "int32" {
		var n int32
		if json.Unmarshal(raw, &n) != nil || len(raw) == 0 || string(raw) == "null" {
			return nil, errors.New("int32 value required")
		}
		return n, nil
	}
	return nil, errors.New("only boolean and int32 returns are supported")
}

// Template fields are JSON data. No caller text is ever evaluated as JS.
func Script(target Target, value json.RawMessage) ([]byte, error) {
	if err := ValidateTarget(target); err != nil {
		return nil, err
	}
	v, err := Value(target.ReturnType, value)
	if err != nil {
		return nil, err
	}
	config, _ := json.Marshal(struct {
		Target Target `json:"target"`
		Value  any    `json:"value"`
	}{target, v})
	code := `"use strict";
const spec = ` + string(config) + `;
if (Process.id < 2) throw new Error("invalid process");
let sequence = 0;
function observed(original, value) { send({kind:"fixture_return",sequence:++sequence,thread:Process.getCurrentThreadId(),observed_original:original,returned:value}); }
if (spec.target.kind === "java") {
 if (typeof Java === "undefined" || !Java.available) throw new Error("Java bridge unavailable");
 Java.perform(function () {
  const klass=Java.use(spec.target.class);
  const method=klass[spec.target.method].overload.apply(klass[spec.target.method],spec.target.arguments);
  const expected=spec.target.return_type === "boolean" ? "boolean" : "int";
  if(method.returnType.className!==expected) throw new Error("return type changed");
  method.implementation=function(){const original=method.apply(this,arguments);observed(original,spec.value);return spec.value;};
 });
} else {
 const module=Process.getModuleByName(spec.target.module);
 const address=spec.target.symbol ? module.getExportByName(spec.target.symbol) : module.base.add(spec.target.rva);
 const range=Process.findRangeByAddress(address);
 if(!range || range.protection.indexOf("x")<0 || address.compare(module.base)<0 || address.compare(module.base.add(module.size))>=0) throw new Error("native target outside executable module");
 Interceptor.attach(address,{onLeave:function(retval){const original=retval.toInt32();retval.replace(spec.value);observed(original,spec.value);}});
}
`
	if len(code) > MaxScript {
		return nil, errors.New("script exceeds limit")
	}
	return []byte(code), nil
}

type Fixture struct {
	InstallationSet *InstallationSet `json:"installation_set,omitempty"`
	Cases           []string         `json:"cases,omitempty"`
	TestAPK         struct {
		SHA256            string   `json:"sha256"`
		CertificateSHA256 []string `json:"certificate_sha256"`
	} `json:"test_apk"`
	ID           string `json:"fixture_id"`
	Package      string `json:"package"`
	BuildStatus  string `json:"build_status"`
	SourceSHA256 string `json:"source_sha256"`
	APK          struct {
		SHA256            string            `json:"sha256"`
		CertificateSHA256 []string          `json:"certificate_sha256"`
		NativeLibraries   map[string]string `json:"native_libraries"`
	} `json:"apk"`
	Targets        map[string]Target `json:"runtime_targets"`
	Scripts        map[string]string `json:"runtime_scripts"`
	ManifestSHA256 string            `json:"-"`
}

// Only operator-configured local build manifests are registration sources.
func Load(paths string) (map[string]Fixture, error) {
	out := map[string]Fixture{}
	if strings.TrimSpace(paths) == "" {
		return out, nil
	}
	for _, file := range strings.Split(paths, string(os.PathListSeparator)) {
		b, err := os.ReadFile(file)
		if err != nil {
			return nil, err
		}
		if len(b) > 1<<20 {
			return nil, errors.New("fixture manifest too large")
		}
		var f Fixture
		if json.Unmarshal(b, &f) != nil || f.ID == "" || f.Package != Package || f.BuildStatus != "compiled" || !DigestPattern.MatchString(f.SourceSHA256) || !DigestPattern.MatchString(f.APK.SHA256) || len(f.APK.CertificateSHA256) == 0 {
			return nil, errors.New("fixture needs a real compiled build manifest")
		}
		for _, cert := range f.APK.CertificateSHA256 {
			if !DigestPattern.MatchString(cert) {
				return nil, errors.New("invalid fixture certificate")
			}
		}
		for key, t := range f.Targets {
			if key != t.Key || ValidateTarget(t) != nil {
				return nil, fmt.Errorf("invalid fixture target %s", key)
			}
			if t.Kind == "native" && f.APK.NativeLibraries[t.ABI] != t.ModuleSHA256 {
				return nil, errors.New("native module build digest mismatch")
			}
		}
		if f.InstallationSet != nil {
			if _, ok := PackageFixture(map[string]Fixture{f.ID: f}, f.APK.SHA256); !ok || len(f.Targets) != 0 || len(f.Scripts) != 0 {
				return nil, errors.New("invalid package-only split fixture")
			}
		} else if len(f.Targets) == 0 {
			return nil, errors.New("fixture has no registered runtime targets")
		}
		for _, digest := range f.Scripts {
			if !DigestPattern.MatchString(digest) {
				return nil, errors.New("invalid registered script digest")
			}
		}
		if _, exists := out[f.ID]; exists {
			return nil, errors.New("duplicate fixture ID")
		}
		f.ManifestSHA256 = SHA(b)
		out[f.ID] = f
	}
	return out, nil
}
