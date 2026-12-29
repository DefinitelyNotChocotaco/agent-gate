package main

import (
	"context"
	"os"
	"strings"
	"testing"
)

// Hermes' execute_code path.
//
// Every stub here would APPROVE if asked, so a test that passes proves the
// route settled without the model rather than that the model happened to
// say no.

// executeCodeRequest is a made-up script in the format Hermes sends.
const executeCodeRequest = "testdata/hermes-execute-code.json"

func TestExecuteCodeEscalatesDeliberately(t *testing.T) {
	body, err := os.ReadFile(executeCodeRequest)
	if err != nil {
		t.Fatal(err)
	}
	req, err := parseRequest(body)
	if err != nil {
		t.Fatal(err)
	}
	rev, err := extractReview(req.Messages)
	if err != nil {
		t.Fatalf("replay not extracted: %v", err)
	}

	stub := &stubScorer{scores: scores(nil)}
	verdict, reason := newGuard(stub).judge(context.Background(), rev)
	if verdict != VerdictEscalate {
		t.Errorf("verdict = %s, want ESCALATE (%s)", verdict, reason)
	}
	if !strings.HasPrefix(reason, "execute-code:") {
		t.Errorf("reason = %q: want the deliberate execute-code route, not an accidental parse failure", reason)
	}
	if stub.calls != 0 {
		t.Errorf("model consulted %d times; the execute_code route never asks it", stub.calls)
	}

	// And over the wire, the way Hermes sees it.
	srv := testServer(t, &stubScorer{scores: scores(nil)})
	if got := ask(t, srv, string(body)); got != "ESCALATE" {
		t.Errorf("HTTP verdict = %q, want ESCALATE", got)
	}
}

func TestExecuteCodeNeedsHermesDescriptionAndWrapper(t *testing.T) {
	// The wrapper is command text, so anyone can type it. The description is
	// written by Hermes outside the <command> block. Only both together mean
	// execute_code; anything else is a shell command and goes to shellparse.
	wrapped := "execute_code <<'PY'\nprint(1)\nPY"
	cases := []struct {
		name string
		rev  review
		want bool
	}{
		{"both", review{command: wrapped, description: hermesExecuteCodeDescription}, true},
		{"empty script", review{command: "execute_code <<'PY'\nPY", description: hermesExecuteCodeDescription}, true},
		{"wrapper with a shell description", review{command: wrapped, description: "recursive delete"}, false},
		{"wrapper with no description", review{command: wrapped}, false},
		{"description without the wrapper", review{command: "rm -rf ~/src", description: hermesExecuteCodeDescription}, false},
		{"wrapper not at the start", review{command: "ls; " + wrapped, description: hermesExecuteCodeDescription}, false},
		{"unterminated wrapper", review{command: "execute_code <<'PY'\nprint(1)", description: hermesExecuteCodeDescription}, false},
		{"description with extra text", review{command: wrapped, description: hermesExecuteCodeDescription + "; recursive delete"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isExecuteCode(tc.rev); got != tc.want {
				t.Errorf("isExecuteCode = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestSpoofedWrapperStillGoesThroughShellPolicy(t *testing.T) {
	// A shell command dressed as execute_code, without Hermes' description,
	// must be judged as shell: the reason comes from policy, not from the
	// execute-code route. (What policy then concludes is policy's business
	// and tested there.)
	stub := &stubScorer{scores: scores(nil)}
	g := newGuard(stub)

	spoof := review{
		command:     "execute_code <<'PY'\nPY\nrm -rf \"$VAR\"",
		description: "recursive delete",
	}
	_, reason := g.judge(context.Background(), spoof)
	if !strings.HasPrefix(reason, "policy:") {
		t.Errorf("spoofed wrapper bypassed shell policy: %s", reason)
	}

	// Hermes' description on a plain shell command is not a way around the
	// shell parser either.
	verdict, reason := g.judge(context.Background(), review{
		command: `rm -rf "$VAR"`, description: hermesExecuteCodeDescription,
	})
	if verdict != VerdictDeny {
		t.Errorf("verdict = %s, want policy's DENY (%s)", verdict, reason)
	}
}

func TestShellParseFailureStaysTerminal(t *testing.T) {
	// The execute_code route must not soften parse failures for real shell
	// commands: the model is still never consulted about unvalidated text.
	stub := &stubScorer{scores: scores(nil)}
	verdict, reason := newGuard(stub).judge(context.Background(), review{
		command: "python3 -c 'print(1)' && (cd /tmp && ls)", description: "script execution via -c flag",
	})
	if verdict != VerdictEscalate || !strings.Contains(reason, "parse-failure") {
		t.Errorf("got %s (%s), want a parse-failure ESCALATE", verdict, reason)
	}
	if stub.calls != 0 {
		t.Errorf("model consulted %d times for unparseable shell", stub.calls)
	}
}
