package main

import (
	"context"
	"strings"
)

// Hermes sends execute_code scripts through the shell approval path, wrapped as
// `execute_code <<'PY'\n<code>\nPY`. They always escalate:
//
//   - They run unsandboxed, with network, files, and subprocesses.
//   - Their Python session persists, so a harmless-looking script can call
//     something an earlier one defined.
//   - Hermes strips shell-style comments first, which can remove real Python, so
//     the text here may not be what runs.

// hermesExecuteCodeDescription is copied verbatim from Hermes' tools/approval.py.
// Hermes writes it outside the <command> block, where the agent can't. If the
// wording changes, scripts escalate as parse failures instead.
const hermesExecuteCodeDescription = "execute_code script execution. The script can spawn " +
	"subprocesses or mutate files without passing through terminal command approval; " +
	"approval is one-shot for this run."

// The wrapper Hermes builds around a script. The agent could type this itself.
const (
	executeCodeOpen  = "execute_code <<'PY'\n"
	executeCodeClose = "\nPY"
)

// isExecuteCode reports whether a request is an execute_code script. It needs
// both Hermes' description and the wrapper, so a shell command can't use either
// one to skip the rules.
func isExecuteCode(r review) bool {
	// An empty script arrives as `execute_code <<'PY'\nPY`, sharing one newline.
	return r.description == hermesExecuteCodeDescription &&
		len(r.command) >= len(executeCodeOpen)+len(executeCodeClose)-1 &&
		strings.HasPrefix(r.command, executeCodeOpen) &&
		strings.HasSuffix(r.command, executeCodeClose)
}

// judge routes a request to the layer that can decide it.
func (g *guard) judge(ctx context.Context, r review) (Verdict, string) {
	if isExecuteCode(r) {
		return VerdictEscalate, "execute-code: unsandboxed Python in a persistent kernel; " +
			"not judged from its text, a person decides"
	}
	return g.decide(ctx, r.command)
}
