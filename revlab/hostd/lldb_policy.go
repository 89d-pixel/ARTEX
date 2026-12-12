package hostd

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

// LLDB command policy for revlab_dbg_exec.
//
// The previous denylist regex (`\bscript\b`, `platform\s+shell`, ...) was
// bypassable three ways, each giving a shell on the host:
//   - LLDB accepts any unambiguous prefix: "scri import os" == "script ...",
//     "pla sh id" == "platform shell id";
//   - commands can carry nested commands: `target stop-hook add -o "..."`,
//     `breakpoint command add`, `breakpoint set -C "..."`;
//   - `run` is an alias with shell argument expansion, so `run $(id)` executes.
//
// So this is an allowlist: the first word and (where listed) the second word
// must match exactly — exact matching is what defeats prefix abbreviations —
// and options that attach nested commands, scripted classes, shells or output
// files are refused.

// lldbAllowedCommands maps an allowed first word to its allowed second words.
// A nil slice means the command takes free-form arguments (addresses, symbols).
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

// lldbForbiddenLongOptions apply to every command: they attach nested LLDB
// commands, Python, a launch shell, or write files on the host.
var lldbForbiddenLongOptions = []string{
	"--command", "--one-liner", "--python-class", "--python-function", "--script-type",
	"--script-class", "--structured-data-key", "--structured-data-value",
	"--shell", "--shell-expand-args", "--outfile", "--append-outfile",
	"--stdin", "--stdout", "--stderr", "--working-dir", "--plugin", "--source",
}

// lldbForbiddenShortFlags lists, per command, short-option letters with the
// same effect. Short options are command-specific (`-c` is a condition for
// `breakpoint set` but the launch shell for `process launch`), hence the map.
// Any token whose letters contain one is refused, which also catches bundles
// such as `-oC`.
var lldbForbiddenShortFlags = map[string]string{
	"breakpoint set": "CPkv", // -C command, -P python class, -k/-v its data
	"b":              "CPkv",
	"process launch": "cXioewpCkv", // shell, shell-expand, stdio files, workdir, plugin, script class
	"memory read":    "o",          // --outfile
	"x":              "o",
}

var errLLDBNotAllowed = errors.New("debugger command not allowed")

// validateLLDBCommand checks one `lldb -o` command against the policy.
func validateLLDBCommand(raw string) error {
	if strings.ContainsAny(raw, "\r\n\x00") {
		return fmt.Errorf("%w: %q contains a line break or NUL", errLLDBNotAllowed, raw)
	}
	if reLLDBForbidden.MatchString(raw) {
		return fmt.Errorf("%w: %q mentions script/shell commands", errLLDBNotAllowed, raw)
	}
	tokens := strings.Fields(raw)
	if len(tokens) == 0 {
		return fmt.Errorf("%w: empty command", errLLDBNotAllowed)
	}
	first := tokens[0]
	// gdb-style format suffixes: x/16xw, p/x.
	if base, _, ok := strings.Cut(first, "/"); ok && (base == "x" || base == "p" || base == "po") {
		first = base
	}
	subs, ok := lldbAllowedCommands[first]
	if !ok {
		return fmt.Errorf("%w: %q is not an allowed inspection command (allowed first words: image, target, disassemble, register, memory, x, bt, thread, frame, breakpoint, b, process, run, continue, next, step, finish, ni, si, expression, p, po — no abbreviations)", errLLDBNotAllowed, tokens[0])
	}
	scope := first
	if subs != nil {
		if len(tokens) < 2 || !slices.Contains(subs, tokens[1]) {
			return fmt.Errorf("%w: %q needs one of these subcommands, spelled out: %s", errLLDBNotAllowed, first, strings.Join(subs, ", "))
		}
		scope = first + " " + tokens[1]
	}
	if (first == "run" || first == "r") && len(tokens) > 1 {
		return fmt.Errorf("%w: `run` expands its arguments through a shell; use `process launch -- <args>`", errLLDBNotAllowed)
	}

	banned := lldbForbiddenShortFlags[scope]
	for _, tok := range tokens[1:] {
		// Quotes and backslashes are stripped by LLDB's argument parser, so
		// `"-C"` and `\-C` reach the option parser as -C.
		opt := strings.TrimLeft(strings.Trim(tok, `"'`), `\`)
		if strings.HasPrefix(opt, "--") {
			name, _, _ := strings.Cut(opt, "=")
			for _, f := range lldbForbiddenLongOptions {
				if name == f {
					return fmt.Errorf("%w: option %s is refused (nested commands, scripting, shells or host file output)", errLLDBNotAllowed, name)
				}
			}
			continue
		}
		if banned != "" && len(opt) > 1 && opt[0] == '-' && strings.ContainsAny(opt[1:], banned) {
			return fmt.Errorf("%w: option %s is refused for %q (nested commands, scripting, shells or host file output)", errLLDBNotAllowed, opt, scope)
		}
	}
	return nil
}
