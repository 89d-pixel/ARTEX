package callgraph

import "strings"

// NormalizeNodeID canonicalizes a call-graph node ID by trimming outer
// whitespace and collapsing any extraneous whitespace inside embedded JVM/JNI
// method descriptors (e.g. "(Landroid/content/res/AssetManager; Ljava/lang/String;)Z"
// -> "(Landroid/content/res/AssetManager;Ljava/lang/String;)Z", and
// "([B [B)Z" -> "([B[B)Z"). Non-JVM IDs and C/C++ signatures are returned
// unchanged (aside from outer whitespace trimming).
func NormalizeNodeID(id string) string {
	trimmed := strings.TrimSpace(id)
	if trimmed == "" {
		return ""
	}
	return NormalizeJNIDescriptor(trimmed)
}

// NormalizeJNIDescriptor collapses whitespace (and stray commas between
// descriptor tokens) inside a JVM/JNI method descriptor `(<params>)<ret>`
// whether standalone or suffixed onto a method symbol/node ID.
//
// Only strictly valid JVM/JNI method descriptors are rewritten; human-readable
// C/C++/Java signatures like "bool CheckLicense(void*)" or stack frames like
// "LoginButton.onClick(LoginButton.java:88)" are left untouched.
func NormalizeJNIDescriptor(s string) string {
	openIdx := strings.LastIndexByte(s, '(')
	if openIdx < 0 {
		return s
	}
	closeRel := strings.IndexByte(s[openIdx+1:], ')')
	if closeRel < 0 {
		return s
	}
	closeIdx := openIdx + 1 + closeRel

	prefix := s[:openIdx]
	// Real JVM/JNI IDs and method symbols never contain whitespace before '('.
	// Skipping prefixes with spaces avoids touching prose or C/C++ signatures
	// such as "bool foo(I)V".
	if strings.ContainsAny(prefix, " \t\r\n") {
		return s
	}

	retTrim := strings.TrimSpace(s[closeIdx+1:])
	if !isJVMReturnDescriptor(retTrim) {
		return s
	}

	params := s[openIdx+1 : closeIdx]
	compactParams, ok := compactJVMParamDescriptors(params)
	if !ok {
		return s
	}

	if compactParams == params && retTrim == s[closeIdx+1:] {
		return s
	}
	return prefix + "(" + compactParams + ")" + retTrim
}

func isJVMPrimitive(c byte) bool {
	switch c {
	case 'B', 'C', 'D', 'F', 'I', 'J', 'S', 'Z':
		return true
	default:
		return false
	}
}

func isJVMReturnDescriptor(ret string) bool {
	if ret == "" {
		return false
	}
	if ret == "V" {
		return true
	}
	end, ok := consumeJVMFieldDescriptor(ret, 0)
	return ok && end == len(ret)
}

// consumeJVMFieldDescriptor parses a single JVM field type descriptor starting
// at s[pos] and returns the next index after it.
func consumeJVMFieldDescriptor(s string, pos int) (int, bool) {
	n := len(s)
	for pos < n && s[pos] == '[' {
		pos++
	}
	if pos >= n {
		return 0, false
	}
	c := s[pos]
	if isJVMPrimitive(c) {
		return pos + 1, true
	}
	if c != 'L' {
		return 0, false
	}
	semi := strings.IndexByte(s[pos+1:], ';')
	if semi <= 0 {
		return 0, false
	}
	className := s[pos+1 : pos+1+semi]
	for i := 0; i < len(className); i++ {
		ch := className[i]
		if ch <= ' ' || ch == '(' || ch == ')' || ch == '[' || ch == ',' || ch == ';' {
			return 0, false
		}
	}
	return pos + 1 + semi + 1, true
}

// compactJVMParamDescriptors validates that params consists solely of zero or
// more JVM field descriptors separated by optional whitespace or commas, and
// returns the canonical whitespace-free descriptor sequence.
func compactJVMParamDescriptors(params string) (string, bool) {
	var b strings.Builder
	b.Grow(len(params))
	i, n := 0, len(params)
	for i < n {
		ch := params[i]
		if ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' || ch == ',' {
			i++
			continue
		}
		next, ok := consumeJVMFieldDescriptor(params, i)
		if !ok {
			return "", false
		}
		b.WriteString(params[i:next])
		i = next
	}
	return b.String(), true
}
