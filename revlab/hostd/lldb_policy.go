package hostd

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

// LLDB command policy for revlab_dbg_exec.
//
// Strict allowlist for commands, subcommands, AND per-subcommand options:
//   - Exact command and subcommand names defeat LLDB unique-prefix abbreviations
//     ("scri", "pla sh", "breakpoint com").
//   - Per-subcommand option allowlists defeat long-option prefix abbreviations
//     ("--comm" -> "--command", "--sh" -> "--shell") and environment injection
//     ("-v", "--environment" on `process launch`).
//   - Backslashes and quotes inside option tokens (`"-C"`, `--c"omm"`, `\-C`)
//     are refused outright so LLDB's argument dequoting cannot smuggle flags.

// lldbAllowedCommands maps an allowed first word to its allowed second words.
// A nil slice means the command has no subcommand word.
var lldbAllowedCommands = map[string][]string{
	"image":       {"list", "lookup", "dump", "show-unwind"},
	"target":      {"modules", "list", "variable", "symbols"},
	"disassemble": nil, "dis": nil, "di": nil,
	"register":   {"read"},
	"memory":     {"read", "find", "region"},
	"x":          nil, // alias of `memory read`
	"bt":         nil,
	"thread":     {"backtrace", "list", "info", "select", "step-in", "step-over", "step-out", "step-inst", "step-inst-over", "continue", "until"},
	"frame":      {"variable", "info", "select"},
	"breakpoint": {"set", "list", "delete", "enable", "disable"},
	"b":          nil, // _regexp-break, expands to `breakpoint set`
	"process":    {"launch", "continue", "status", "kill", "interrupt", "detach"},
	"run":        nil, "r": nil, // checked below: no arguments
	"continue": nil, "c": nil,
	"next": nil, "n": nil, "step": nil, "s": nil, "finish": nil, "ni": nil, "si": nil,
	// Expressions run inside the debuggee (the sample itself), not the host.
	"expression": nil, "p": nil, "po": nil,
}

type lldbOptionPolicy struct {
	short string   // allowed single-letter short flags (bundled or individual)
	long  []string // exact allowed --long flags (no prefix abbreviations!)
}

// lldbAllowedOptions enumerates the exact safe options permitted for each
// allowed scope. Any option not listed here is refused.
var lldbAllowedOptions = map[string]lldbOptionPolicy{
	"image list":        {short: "abdfghmorstu", long: []string{"arch", "basename", "fullpath", "header", "module", "no-dependents", "offset", "resolve-path", "sections", "summary", "triple", "uuid"}},
	"image lookup":      {short: "aFfnrsv", long: []string{"address", "file", "function", "name", "regex", "symbol", "type", "verbose", "all"}},
	"image dump":        {short: "s", long: []string{"sections", "symtab", "symfile", "line-table"}},
	"image show-unwind": {short: "an", long: []string{"address", "name"}},

	"target modules":  {short: "afnsv", long: []string{"address", "file", "name", "symbol", "verbose"}},
	"target list":     {},
	"target variable": {short: "fGLST", long: []string{"format", "no-args", "raw-output", "show-types", "scope"}},
	"target symbols":  {},

	"disassemble": {short: "abcFflmnpSs", long: []string{"address", "bytes", "count", "end-address", "file", "force", "frame", "line", "mixed", "name", "pc", "start-address"}},
	"dis":         {short: "abcFflmnpSs", long: []string{"address", "bytes", "count", "end-address", "file", "force", "frame", "line", "mixed", "name", "pc", "start-address"}},
	"di":          {short: "abcFflmnpSs", long: []string{"address", "bytes", "count", "end-address", "file", "force", "frame", "line", "mixed", "name", "pc", "start-address"}},

	"register read": {short: "af", long: []string{"all", "alternate", "format", "set"}},

	"memory read":   {short: "AbfGclns", long: []string{"binary", "count", "force", "format", "gdb-format", "num-per-line", "size", "show-as-ascii"}},
	"memory find":   {short: "ces", long: []string{"count", "expression", "string"}},
	"memory region": {short: "a", long: []string{"all"}},
	"x":             {short: "AbfGclns", long: []string{"count", "force", "format", "size"}},

	"bt":                {short: "c", long: []string{"count", "all"}},
	"thread backtrace":  {short: "c", long: []string{"count", "start", "extended", "all"}},
	"thread list":       {},
	"thread info":       {short: "s", long: []string{"json"}},
	"thread select":     {},
	"thread step-in":    {short: "c", long: []string{"count", "end-line", "step-in-target"}},
	"thread step-over":  {short: "c", long: []string{"count"}},
	"thread step-out":   {},
	"thread step-inst":  {short: "c", long: []string{"count"}},
	"thread step-inst-over": {short: "c", long: []string{"count"}},
	"thread continue":   {},
	"thread until":      {short: "a", long: []string{"address"}},

	"frame variable": {short: "aDfGLST", long: []string{"depth", "format", "no-args", "no-locals", "raw-output", "show-globals", "show-types"}},
	"frame info":     {},
	"frame select":   {short: "r", long: []string{"relative"}},

	// Note: -c is a breakpoint condition (NOT shell), while -C / --command /
	// -P / --python-class / -k / -v are intentionally omitted from the allowlist.
	"breakpoint set":     {short: "aBcfHilMnors", long: []string{"address", "basename", "condition", "file", "func-regex", "hardware", "ignore-count", "line", "method", "name", "one-shot", "selector", "shlib"}},
	"breakpoint list":    {short: "bfiv", long: []string{"brief", "full", "internal", "verbose"}},
	"breakpoint delete":  {short: "f", long: []string{"force"}},
	"breakpoint enable":  {},
	"breakpoint disable": {},
	"b":                  {short: "aBcfHilMnors", long: []string{"address", "basename", "condition", "file", "func-regex", "hardware", "ignore-count", "line", "method", "name", "one-shot", "selector", "shlib"}},

	// Note: ONLY safe launch flags are allowed; -v/--environment, -c/--shell,
	// -X/--shell-expand-args, -i/-o/-e/--stdin/--stdout/--stderr, -w/--working-dir,
	// -p/--plugin, -C/-k/-v are all excluded!
	"process launch":    {short: "As", long: []string{"disable-aslr", "stop-at-entry"}},
	"process continue":  {short: "i", long: []string{"ignore-count"}},
	"process status":    {short: "v", long: []string{"verbose"}},
	"process kill":      {},
	"process interrupt": {},
	"process detach":    {short: "s", long: []string{"keep-stopped"}},

	"run": {}, "r": {},
	"continue": {}, "c": {},
	"next": {}, "n": {}, "step": {}, "s": {}, "finish": {}, "ni": {}, "si": {},

	"expression": {short: "fLOT", long: []string{"format", "object-description", "raw-output", "show-types", "unwind-on-error"}},
	"p":          {short: "fLOT", long: []string{"format", "object-description", "raw-output", "show-types"}},
	"po":         {short: "fLOT", long: []string{"format", "object-description", "raw-output", "show-types"}},
}

var errLLDBNotAllowed = errors.New("debugger command not allowed")

// splitLLDBTokens splits an LLDB command line into tokens while keeping
// balanced single-quoted literals together (e.g. -c 'x == 1') and rejecting
// backslashes or unmatched/nested quoting tricks.
func splitLLDBTokens(raw string) ([]string, error) {
	if strings.ContainsRune(raw, '\\') {
		return nil, fmt.Errorf("%w: backslashes are not permitted in debugger commands", errLLDBNotAllowed)
	}
	var tokens []string
	var cur strings.Builder
	inQuote := byte(0)
	tokHasQuote := false
	tokStartedWithQuote := false

	flush := func() error {
		if cur.Len() == 0 && !tokHasQuote {
			return nil
		}
		tok := cur.String()
		// Reject quote smuggling inside option tokens (e.g. `"-C"`, `--c"omm"`, `-'C'`).
		if tokHasQuote && (strings.HasPrefix(tok, "-") || !tokStartedWithQuote) {
			return fmt.Errorf("%w: quoted option or internal quotes in token %q are not allowed", errLLDBNotAllowed, tok)
		}
		tokens = append(tokens, tok)
		cur.Reset()
		tokHasQuote = false
		tokStartedWithQuote = false
		return nil
	}

	for i := 0; i < len(raw); i++ {
		ch := raw[i]
		if inQuote != 0 {
			if ch == inQuote {
				inQuote = 0
				// If immediately followed by non-space, that's an internal quote splice (e.g. `--c"omm"`).
				if i+1 < len(raw) && raw[i+1] != ' ' && raw[i+1] != '\t' {
					return nil, fmt.Errorf("%w: internal quotes inside token are not allowed", errLLDBNotAllowed)
				}
			} else {
				cur.WriteByte(ch)
			}
			continue
		}
		switch ch {
		case ' ', '\t':
			if err := flush(); err != nil {
				return nil, err
			}
		case '\'', '"':
			if cur.Len() > 0 {
				return nil, fmt.Errorf("%w: internal quotes inside token are not allowed", errLLDBNotAllowed)
			}
			inQuote = ch
			tokHasQuote = true
			tokStartedWithQuote = true
		default:
			cur.WriteByte(ch)
		}
	}
	if inQuote != 0 {
		return nil, fmt.Errorf("%w: unterminated quote in command", errLLDBNotAllowed)
	}
	if err := flush(); err != nil {
		return nil, err
	}
	return tokens, nil
}

// validateLLDBCommand checks one `lldb -o` command against the strict
// command + subcommand + per-subcommand option allowlist.
func validateLLDBCommand(raw string) error {
	if strings.ContainsAny(raw, "\r\n\x00`") {
		return fmt.Errorf("%w: %q contains forbidden control characters or backticks", errLLDBNotAllowed, raw)
	}
	if strings.Contains(raw, "$(") {
		return fmt.Errorf("%w: command substitution is not allowed", errLLDBNotAllowed)
	}
	if reLLDBForbidden.MatchString(raw) {
		return fmt.Errorf("%w: %q mentions script/shell commands", errLLDBNotAllowed, raw)
	}
	tokens, err := splitLLDBTokens(raw)
	if err != nil {
		return err
	}
	if len(tokens) == 0 {
		return fmt.Errorf("%w: empty command", errLLDBNotAllowed)
	}
	first := tokens[0]
	// gdb-style format suffixes: x/16xw, p/x.
	if base, suffix, ok := strings.Cut(first, "/"); ok && (base == "x" || base == "p" || base == "po") {
		if suffix == "" || strings.ContainsAny(suffix, " \t-'\"\\") {
			return fmt.Errorf("%w: invalid format suffix in %q", errLLDBNotAllowed, tokens[0])
		}
		first = base
	}
	subs, ok := lldbAllowedCommands[first]
	if !ok {
		return fmt.Errorf("%w: %q is not an allowed inspection command (no abbreviations)", errLLDBNotAllowed, tokens[0])
	}
	scope := first
	argStart := 1
	if subs != nil {
		if len(tokens) < 2 || !slices.Contains(subs, tokens[1]) {
			return fmt.Errorf("%w: %q needs one of these subcommands, spelled out: %s", errLLDBNotAllowed, first, strings.Join(subs, ", "))
		}
		scope = first + " " + tokens[1]
		argStart = 2
	}
	if (first == "run" || first == "r") && len(tokens) > 1 {
		return fmt.Errorf("%w: `run` expands its arguments through a shell; use `process launch -- <args>`", errLLDBNotAllowed)
	}

	policy := lldbAllowedOptions[scope]
	for i := argStart; i < len(tokens); i++ {
		tok := tokens[i]
		// Everything after `--` is passed as literal positional arguments
		// (e.g. debuggee argv for `process launch -- --flag value`).
		if tok == "--" {
			break
		}
		if strings.HasPrefix(tok, "--") {
			name, _, _ := strings.Cut(tok, "=")
			longName := strings.TrimPrefix(name, "--")
			if longName == "" || !slices.Contains(policy.long, longName) {
				return fmt.Errorf("%w: option %q is not in the allowlist for %q", errLLDBNotAllowed, name, scope)
			}
			continue
		}
		if len(tok) > 1 && tok[0] == '-' {
			// Allow negative numeric literal arguments for memory/frame offsets only when purely digits (e.g. -1).
			if isSignedIntLiteral(tok) {
				continue
			}
			for _, ch := range tok[1:] {
				if !strings.ContainsRune(policy.short, ch) {
					return fmt.Errorf("%w: short option -%c in %q is not in the allowlist for %q", errLLDBNotAllowed, ch, tok, scope)
				}
			}
		}
	}
	return nil
}

func isSignedIntLiteral(s string) bool {
	if len(s) < 2 || s[0] != '-' {
		return false
	}
	for _, r := range s[1:] {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}
