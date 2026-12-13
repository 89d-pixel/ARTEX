package hostd

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

var (
	reLLDBWriteForbidden = regexp.MustCompile(`(?i)\b(memory\s+write|register\s+write)\b`)
	reCDBHexAddr         = regexp.MustCompile(`^(?:0[xX])?[0-9a-fA-F]{1,16}$`)
	reCDBSafeSymbol      = regexp.MustCompile(`^[A-Za-z0-9_.*?!:@+$+-]{1,128}$`)
	reCDBRegName         = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9]{0,15}$`)
	reCDBLengthSpec      = regexp.MustCompile(`^[Ll](?:0[xX])?[0-9a-fA-F]{1,4}$`)
	reCDBWatchSize       = regexp.MustCompile(`^[rwRW][1248]$`)
	reCDBDecSmall        = regexp.MustCompile(`^[0-9]{1,5}$`)
)

// LLDB command policy for revlab_dbg_exec and managed debug sessions.
//
// Strict allowlist for commands, subcommands, AND per-subcommand options:
//   - Exact command and subcommand names defeat LLDB unique-prefix abbreviations
//     ("scri", "pla sh", "breakpoint com").
//   - Per-subcommand option allowlists defeat long-option prefix abbreviations
//     ("--comm" -> "--command", "--sh" -> "--shell") and environment injection
//     ("-v", "--environment" on `process launch`).
//   - Backslashes, pipes, redirects, semicolons, backticks, command substitution,
//     and quotes inside option tokens (`"-C"`, `--c"omm"`, `\-C`) are refused
//     outright so LLDB's argument dequoting cannot smuggle flags.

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
	"watchpoint": {"set", "list", "delete"},
	"process":    {"launch", "attach", "continue", "status", "kill", "interrupt", "detach"},
	"run":        nil, "r": nil, // checked below: no arguments
	"continue": nil, "c": nil,
	"next": nil, "n": nil, "step": nil, "s": nil, "finish": nil, "ni": nil, "si": nil, "stepi": nil, "nexti": nil,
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

	"watchpoint set":    {short: "sw", long: []string{"size", "watch"}},
	"watchpoint list":   {short: "bfv", long: []string{"brief", "full", "verbose"}},
	"watchpoint delete": {short: "f", long: []string{"force"}},

	// Note: ONLY safe launch flags are allowed; -v/--environment, -c/--shell,
	// -X/--shell-expand-args, -i/-o/-e/--stdin/--stdout/--stderr, -w/--working-dir,
	// -p/--plugin, -C/-k/-v are all excluded!
	"process launch":    {short: "As", long: []string{"disable-aslr", "stop-at-entry"}},
	"process attach":    {short: "p", long: []string{"pid"}},
	"process continue":  {short: "i", long: []string{"ignore-count"}},
	"process status":    {short: "v", long: []string{"verbose"}},
	"process kill":      {},
	"process interrupt": {},
	"process detach":    {short: "s", long: []string{"keep-stopped"}},

	"run": {}, "r": {},
	"continue": {}, "c": {},
	"next": {}, "n": {}, "step": {}, "s": {}, "finish": {}, "ni": {}, "si": {}, "stepi": {}, "nexti": {},

	"expression": {short: "fLOT", long: []string{"format", "object-description", "raw-output", "show-types", "unwind-on-error"}},
	"p":          {short: "fLOT", long: []string{"format", "object-description", "raw-output", "show-types"}},
	"po":         {short: "fLOT", long: []string{"format", "object-description", "raw-output", "show-types"}},
}

const (
	DebugPermissionObserve = "observe"
	DebugPermissionControl = "control"
)

var (
	errLLDBNotAllowed        = errors.New("debugger command not allowed")
	errDebugPermissionDenied = errors.New("debugger command requires control permission_mode")
)

// lldbObserveAllowedScopes enumerates the strictly read-only inspection scopes
// permitted in default "observe" permission mode. Execution-control commands
// (continue/stepi/nexti/run), breakpoints/watchpoints mutation, process
// lifecycle mutation, and arbitrary expressions require explicit "control" mode.
var lldbObserveAllowedScopes = map[string]bool{
	"bt":                true,
	"thread backtrace":  true,
	"thread list":       true,
	"thread info":       true,
	"thread select":     true,
	"register read":     true,
	"memory read":       true,
	"memory find":       true,
	"memory region":     true,
	"x":                 true,
	"disassemble":       true,
	"dis":               true,
	"di":                true,
	"image list":        true,
	"image lookup":      true,
	"image dump":        true,
	"image show-unwind": true,
	"target modules":    true,
	"target list":       true,
	"target variable":   true,
	"target symbols":    true,
	"frame variable":    true,
	"frame info":        true,
	"frame select":      true,
	"watchpoint list":   true,
	"breakpoint list":   true,
	"process status":    true,
}

// cdbObserveAllowedCommands enumerates the strictly read-only CDB commands
// permitted in default "observe" permission mode.
var cdbObserveAllowedCommands = map[string]bool{
	"k":   true,
	"kb":  true,
	"kp":  true,
	"kv":  true,
	"kn":  true,
	"r":   true,
	"db":  true,
	"dw":  true,
	"dd":  true,
	"dq":  true,
	"da":  true,
	"du":  true,
	"dps": true,
	"dqs": true,
	"u":   true,
	"uf":  true,
	"lm":  true,
	"lmf": true,
	"lmv": true,
	"dv":  true,
	"bl":  true,
	"~":   true,
	"x":   true,
}

// NormalizeDebugPermissionMode validates and normalizes a debug session
// permission mode. Empty defaults to "observe" (strictly read-only).
func NormalizeDebugPermissionMode(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", DebugPermissionObserve:
		return DebugPermissionObserve, nil
	case DebugPermissionControl:
		return DebugPermissionControl, nil
	default:
		return "", fmt.Errorf("invalid permission_mode %q (want %q or %q)", raw, DebugPermissionObserve, DebugPermissionControl)
	}
}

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

// ValidateLLDBCommand checks one LLDB command against the full allowed command
// + subcommand + per-subcommand option allowlist (control mode).
func ValidateLLDBCommand(raw string) error {
	return validateLLDBCommandForMode(raw, DebugPermissionControl)
}

// ValidateLLDBCommandForMode validates one LLDB command under the requested
// permission mode ("observe" for pure read-only inspection, or "control" for
// controlled stepping/breakpoints/watchpoints).
func ValidateLLDBCommandForMode(raw, permissionMode string) error {
	mode, err := NormalizeDebugPermissionMode(permissionMode)
	if err != nil {
		return fmt.Errorf("%w: %v", errDebugPermissionDenied, err)
	}
	return validateLLDBCommandForMode(raw, mode)
}

// validateLLDBCommand checks one `lldb -o` or interactive LLDB command against
// the strict command + subcommand + per-subcommand option allowlist.
func validateLLDBCommand(raw string) error {
	return validateLLDBCommandForMode(raw, DebugPermissionControl)
}

func validateLLDBCommandForMode(raw, mode string) error {
	if strings.ContainsAny(raw, "\r\n\x00`|><;") {
		return fmt.Errorf("%w: %q contains forbidden control characters, pipes, redirects, semicolons, or backticks", errLLDBNotAllowed, raw)
	}
	if strings.Contains(raw, "$(") {
		return fmt.Errorf("%w: command substitution is not allowed", errLLDBNotAllowed)
	}
	if reLLDBForbidden.MatchString(raw) || reLLDBWriteForbidden.MatchString(raw) {
		return fmt.Errorf("%w: %q mentions forbidden script, shell, or write commands", errLLDBNotAllowed, raw)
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
	// Reject path traversal sequences in all debugger command tokens.
	for _, tok := range tokens[argStart:] {
		if strings.Contains(tok, "..") {
			return fmt.Errorf("%w: path traversal token %q is not allowed", errLLDBNotAllowed, tok)
		}
	}

	if mode == DebugPermissionObserve && !lldbObserveAllowedScopes[scope] {
		return fmt.Errorf("%w: %q is not permitted in %q mode (requires %q permission_mode)", errDebugPermissionDenied, scope, DebugPermissionObserve, DebugPermissionControl)
	}

	switch scope {
	case "process attach":
		return validateLLDBProcessAttach(tokens)
	case "watchpoint set":
		return validateLLDBWatchpointSet(tokens)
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

// validateLLDBProcessAttach permits ONLY `process attach --pid <digits>` (or
// `--pid=<digits>` / `-p <digits>`) with a strictly positive integer PID.
func validateLLDBProcessAttach(tokens []string) error {
	var pidStr string
	switch len(tokens) {
	case 3:
		if strings.HasPrefix(tokens[2], "--pid=") {
			pidStr = strings.TrimPrefix(tokens[2], "--pid=")
		} else {
			return fmt.Errorf("%w: process attach only allows --pid <positive_integer>", errLLDBNotAllowed)
		}
	case 4:
		if tokens[2] != "--pid" && tokens[2] != "-p" {
			return fmt.Errorf("%w: process attach option %q is not allowed (only --pid)", errLLDBNotAllowed, tokens[2])
		}
		pidStr = tokens[3]
	default:
		return fmt.Errorf("%w: process attach only allows --pid <positive_integer>", errLLDBNotAllowed)
	}
	if !reDecimalPID.MatchString(pidStr) {
		return fmt.Errorf("%w: invalid pid %q for process attach (strict positive integer required)", errLLDBNotAllowed, pidStr)
	}
	return nil
}

// validateLLDBWatchpointSet permits ONLY:
//
//	watchpoint set expression [-w read|write|read_write] [-s 1|2|4|8] -- <hex_addr>
func validateLLDBWatchpointSet(tokens []string) error {
	if len(tokens) < 5 || tokens[2] != "expression" {
		return fmt.Errorf("%w: watchpoint set only allows `watchpoint set expression [-w write|read|read_write] [-s 1|2|4|8] -- <hex_addr>`", errLLDBNotAllowed)
	}
	i := 3
	sawDashDash := false
	for i < len(tokens) {
		tok := tokens[i]
		if tok == "--" {
			sawDashDash = true
			i++
			break
		}
		switch {
		case tok == "-w" || tok == "--watch":
			if i+1 >= len(tokens) {
				return fmt.Errorf("%w: missing value for %s", errLLDBNotAllowed, tok)
			}
			if err := validateWatchMode(tokens[i+1]); err != nil {
				return err
			}
			i += 2
		case strings.HasPrefix(tok, "--watch="):
			if err := validateWatchMode(strings.TrimPrefix(tok, "--watch=")); err != nil {
				return err
			}
			i++
		case tok == "-s" || tok == "--size":
			if i+1 >= len(tokens) {
				return fmt.Errorf("%w: missing value for %s", errLLDBNotAllowed, tok)
			}
			if err := validateWatchSize(tokens[i+1]); err != nil {
				return err
			}
			i += 2
		case strings.HasPrefix(tok, "--size="):
			if err := validateWatchSize(strings.TrimPrefix(tok, "--size=")); err != nil {
				return err
			}
			i++
		default:
			return fmt.Errorf("%w: option or argument %q is not allowed in watchpoint set expression", errLLDBNotAllowed, tok)
		}
	}
	if !sawDashDash || i != len(tokens)-1 {
		return fmt.Errorf("%w: watchpoint set expression requires `-- <hex_addr>` as the sole target", errLLDBNotAllowed)
	}
	if !reHexAddr.MatchString(tokens[i]) {
		return fmt.Errorf("%w: watchpoint address %q must be a strict hex address (0x...)", errLLDBNotAllowed, tokens[i])
	}
	return nil
}

func validateWatchMode(mode string) error {
	switch mode {
	case "read", "write", "read_write":
		return nil
	default:
		return fmt.Errorf("%w: invalid watchpoint mode %q (want read, write, or read_write)", errLLDBNotAllowed, mode)
	}
}

func validateWatchSize(sz string) error {
	switch sz {
	case "1", "2", "4", "8":
		return nil
	default:
		return fmt.Errorf("%w: invalid watchpoint size %q (must be 1, 2, 4, or 8)", errLLDBNotAllowed, sz)
	}
}

// ValidateCDBCommand checks one Windows CDB/WinDbg command against the full
// allowed CDB inspection/control allowlist. It refuses shell escapes (.shell),
// extensions (!), memory/register writes (e*, f, r reg=val, .writemem),
// scripts, pipes, redirects, and command chaining.
func ValidateCDBCommand(raw string) error {
	return validateCDBCommandForMode(raw, DebugPermissionControl)
}

// ValidateCDBCommandForMode validates one CDB command under the requested
// permission mode ("observe" for pure read-only inspection, or "control").
func ValidateCDBCommandForMode(raw, permissionMode string) error {
	mode, err := NormalizeDebugPermissionMode(permissionMode)
	if err != nil {
		return fmt.Errorf("%w: %v", errDebugPermissionDenied, err)
	}
	return validateCDBCommandForMode(raw, mode)
}

func validateCDBCommandForMode(raw, mode string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return fmt.Errorf("%w: empty command", errLLDBNotAllowed)
	}
	if strings.ContainsAny(trimmed, "\r\n\x00`|><;&\\") || strings.Contains(trimmed, "$(") {
		return fmt.Errorf("%w: %q contains forbidden characters or chaining", errLLDBNotAllowed, raw)
	}
	if strings.HasPrefix(trimmed, ".") || strings.HasPrefix(trimmed, "!") {
		return fmt.Errorf("%w: CDB dot/extension commands (%q) are not allowed", errLLDBNotAllowed, trimmed)
	}
	tokens := strings.Fields(trimmed)
	if len(tokens) == 0 {
		return fmt.Errorf("%w: empty command", errLLDBNotAllowed)
	}
	for _, tok := range tokens {
		if strings.Contains(tok, "..") || strings.Contains(tok, "=") {
			return fmt.Errorf("%w: token %q is not allowed in read-only CDB inspection", errLLDBNotAllowed, tok)
		}
	}
	cmd := strings.ToLower(tokens[0])
	if err := validateCDBCommandSyntax(cmd, tokens); err != nil {
		return err
	}
	if mode == DebugPermissionObserve && !cdbObserveAllowedCommands[cmd] {
		return fmt.Errorf("%w: CDB command %q is not permitted in %q mode (requires %q permission_mode)", errDebugPermissionDenied, cmd, DebugPermissionObserve, DebugPermissionControl)
	}
	return nil
}

func validateCDBCommandSyntax(cmd string, tokens []string) error {
	switch cmd {
	case "k", "kb", "kp", "kv", "kn":
		if len(tokens) > 2 {
			return fmt.Errorf("%w: too many arguments for CDB backtrace %q", errLLDBNotAllowed, cmd)
		}
		if len(tokens) == 2 && !reCDBDecSmall.MatchString(tokens[1]) && !reCDBHexAddr.MatchString(tokens[1]) {
			return fmt.Errorf("%w: invalid backtrace depth %q", errLLDBNotAllowed, tokens[1])
		}
		return nil
	case "r":
		if len(tokens) == 1 {
			return nil
		}
		if len(tokens) == 2 && reCDBRegName.MatchString(tokens[1]) {
			return nil
		}
		return fmt.Errorf("%w: CDB register command only permits read-only `r` or `r <reg>`", errLLDBNotAllowed)
	case "db", "dw", "dd", "dq", "da", "du", "dps", "dqs":
		if len(tokens) < 2 || len(tokens) > 3 {
			return fmt.Errorf("%w: CDB memory read %q requires <hex_addr> [L<count>]", errLLDBNotAllowed, cmd)
		}
		if !reCDBHexAddr.MatchString(tokens[1]) {
			return fmt.Errorf("%w: invalid CDB memory address %q", errLLDBNotAllowed, tokens[1])
		}
		if len(tokens) == 3 && !reCDBLengthSpec.MatchString(tokens[2]) {
			return fmt.Errorf("%w: invalid CDB length spec %q", errLLDBNotAllowed, tokens[2])
		}
		return nil
	case "u", "uf":
		if len(tokens) < 2 || len(tokens) > 3 {
			return fmt.Errorf("%w: CDB disassemble %q requires target address or symbol", errLLDBNotAllowed, cmd)
		}
		if !reCDBHexAddr.MatchString(tokens[1]) && !reCDBSafeSymbol.MatchString(tokens[1]) {
			return fmt.Errorf("%w: invalid disassemble target %q", errLLDBNotAllowed, tokens[1])
		}
		if len(tokens) == 3 && !reCDBLengthSpec.MatchString(tokens[2]) {
			return fmt.Errorf("%w: invalid disassemble length %q", errLLDBNotAllowed, tokens[2])
		}
		return nil
	case "lm", "lmf", "lmv", "dv", "bl", "~", "g", "p", "t":
		if len(tokens) > 1 {
			return fmt.Errorf("%w: CDB command %q does not accept extra arguments", errLLDBNotAllowed, cmd)
		}
		return nil
	case "x":
		if len(tokens) != 2 || !reCDBSafeSymbol.MatchString(tokens[1]) {
			return fmt.Errorf("%w: CDB `x` requires a single safe symbol pattern", errLLDBNotAllowed)
		}
		return nil
	case "bp":
		if len(tokens) != 2 || (!reCDBHexAddr.MatchString(tokens[1]) && !reCDBSafeSymbol.MatchString(tokens[1])) {
			return fmt.Errorf("%w: CDB `bp` requires a single address or symbol without command string", errLLDBNotAllowed)
		}
		return nil
	case "bc":
		if len(tokens) != 2 || (tokens[1] != "*" && !reCDBDecSmall.MatchString(tokens[1])) {
			return fmt.Errorf("%w: CDB `bc` requires a breakpoint ID or *", errLLDBNotAllowed)
		}
		return nil
	case "ba":
		if len(tokens) != 3 || !reCDBWatchSize.MatchString(tokens[1]) || !reCDBHexAddr.MatchString(tokens[2]) {
			return fmt.Errorf("%w: CDB `ba` requires `ba <r|w><1|2|4|8> <hex_addr>`", errLLDBNotAllowed)
		}
		return nil
	default:
		return fmt.Errorf("%w: CDB command %q is not in the read-only allowlist", errLLDBNotAllowed, tokens[0])
	}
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
