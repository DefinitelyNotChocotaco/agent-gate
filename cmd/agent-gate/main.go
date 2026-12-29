// Command agent-gate checks what an AI agent wants to run and answers APPROVE,
// DENY, or ESCALATE.
//
// It speaks the OpenAI chat-completion protocol that Hermes uses for approvals.
// Fixed rules decide first. Jev is asked only about what they can't settle.
//
// The gate sees the command and nothing else: no tool output, file contents, or
// agent reasoning that could be used to talk it into a yes.
//
//	JEV_API_KEY=... agent-gate -addr 127.0.0.1:8721
//
// Without an API key only the rules run, and everything else escalates.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/DefinitelyNotChocotaco/agent-gate/jev"
	"github.com/DefinitelyNotChocotaco/agent-gate/shellparse"
)

// maxRequestBytes bounds the request body.
const maxRequestBytes = 1 << 20

func main() {
	addr := flag.String("addr", "127.0.0.1:8721", "listen address")
	model := flag.String("model", jev.DefaultModel, "Jev model alias")
	timeout := flag.Duration("timeout", jev.DefaultTimeout, "per-evaluation timeout")
	safeProgram := flag.String("safe-programs", "",
		"comma-separated programs the operator declares safe (additive; cannot override a deny)")
	surfaceDenies := flag.Bool("surface-denies", false,
		"ask about denials a person can judge (secret paths) instead of refusing them, "+
			"for validating the gate's behavior. Undecidable denials stay refused.")
	flag.Parse()

	g := &guard{parser: shellparse.New(), surfaceDenies: *surfaceDenies}

	if *surfaceDenies {
		// This weakens the gate, so warn on every start.
		log.Print("WARNING: -surface-denies is on. Secret-path and secret-egress " +
			"denials will be ASKED ABOUT instead of refused. Unresolved destructive " +
			"targets stay denied. Turn this off once the gate is validated.")
	}

	if programs := splitList(*safeProgram); len(programs) > 0 {
		g.op.SafePrograms = programs
		log.Printf("operator declared safe programs: %s", strings.Join(programs, ", "))
	}

	// Jev is optional. The rules are the security boundary and run without it.
	if apiKey := apiKeyFromEnv(); apiKey != "" {
		client, err := jev.New(apiKey,
			jev.WithModel(*model),
			jev.WithHTTPClient(&http.Client{Timeout: *timeout}))
		if err != nil {
			log.Fatalf("agent-gate: %v", err)
		}
		g.client = client
		log.Printf("semantic layer enabled (model=%s, timeout=%s)", *model, *timeout)
	} else {
		log.Print("no API key: running deterministic layer only, escalating the gray zone")
	}

	mux := http.NewServeMux()
	// Both paths are served so base_url works with or without /v1.
	mux.HandleFunc("/v1/chat/completions", g.handleCompletions(*model))
	mux.HandleFunc("/chat/completions", g.handleCompletions(*model))
	// A separate caller with separate questions. See intent.go.
	mux.HandleFunc("/v1/intent", g.handleIntent)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintln(w, "ok")
	})

	srv := &http.Server{
		Addr:    *addr,
		Handler: mux,
		// Someone is waiting on the answer, so never hang.
		ReadHeaderTimeout: 10 * time.Second,
		WriteTimeout:      *timeout + 10*time.Second,
	}

	log.Printf("agent-gate listening on %s", *addr)
	if err := srv.ListenAndServe(); err != nil {
		log.Fatalf("agent-gate: %v", err)
	}
}

// handleCompletions serves Hermes' approval requests. It always replies 200 with
// a verdict, so the reason for a failure lands in this service's log.
func (g *guard) handleCompletions(model string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		started := time.Now()
		verdict, reason := g.verdictFor(r)

		body, err := json.Marshal(completion(model, string(verdict)))
		if err != nil {
			// Cannot happen with a fixed struct, but never fail silently.
			log.Printf("verdict=%s encoding failed: %v", VerdictEscalate, err)
			http.Error(w, `{"error":"encoding"}`, http.StatusInternalServerError)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)

		log.Printf("verdict=%s (%s) in %.2fs", verdict, reason, time.Since(started).Seconds())
	}
}

// verdictFor decides about one request. Every failure path yields escalate.
func (g *guard) verdictFor(r *http.Request) (Verdict, string) {
	if r.Method != http.MethodPost {
		return VerdictEscalate, "not a POST"
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, maxRequestBytes))
	if err != nil {
		return VerdictEscalate, fmt.Sprintf("unreadable request: %v", err)
	}

	req, err := parseRequest(body)
	if err != nil {
		return VerdictEscalate, fmt.Sprintf("unparseable request: %v", err)
	}

	rev, err := extractReview(req.Messages)
	if err != nil {
		// Escalate rather than review a guess.
		return VerdictEscalate, err.Error()
	}

	return g.judge(r.Context(), rev)
}

// apiKeyFromEnv reads the key from the environment only. A security tool should
// not go looking for credential files.
func apiKeyFromEnv() string {
	for _, name := range []string{"JEV_API_KEY", "TYPESAFE_API_KEY"} {
		if v := strings.TrimSpace(os.Getenv(name)); v != "" {
			return v
		}
	}
	return ""
}

// splitList parses a comma-separated flag value.
func splitList(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
}
