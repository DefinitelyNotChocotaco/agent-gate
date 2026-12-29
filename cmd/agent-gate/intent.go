package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net/http"
	"strings"
	"time"

	"github.com/DefinitelyNotChocotaco/agent-gate/jev"
)

// The intent endpoint answers: did the person ask for this tool call?
//
// An assistant calls it before a side effect, such as sending a message, that its
// own rules didn't recognize as requested. "Yes" skips the approval prompt.
// Anything else, including any error, keeps it.
//
// The caller decides which tools to send here.

// intentTimeout bounds one evaluation. Measured: 0.20s median, 0.35s worst over
// 75 calls.
const intentTimeout = 5 * time.Second

// Oversized requests are refused, not truncated, so Jev never judges a fragment.
const (
	maxIntentMessageBytes = 16 << 10
	maxIntentArgsBytes    = 32 << 10
)

// neverJudgedTools can run arbitrary code or change files. Callers should not
// send them here; this refuses them if they do.
var neverJudgedTools = map[string]bool{
	"terminal":     true,
	"execute_code": true,
	"process":      true,
	"write_file":   true,
	"patch":        true,
}

// Intent bands, as the wire contract names them.
const (
	bandYes       = "yes"
	bandNo        = "no"
	bandUncertain = "uncertain"
)

// intentRequest is the wire request. Unknown fields are rejected, so a misspelled
// field can't silently drop context.
type intentRequest struct {
	UserMessage              string          `json:"user_message"`
	PreviousAssistantMessage string          `json:"previous_assistant_message"`
	Tool                     string          `json:"tool"`
	Args                     json.RawMessage `json:"args"`
}

// intentResponse is the wire response. Explicit is true only in the yes band.
type intentResponse struct {
	Explicit    bool    `json:"explicit"`
	Probability float64 `json:"probability"`
	Band        string  `json:"band"`
	Reason      string  `json:"reason"`
}

// notExplicit is the answer for every failure path.
func notExplicit(reason string) intentResponse {
	return intentResponse{Explicit: false, Probability: 0, Band: bandUncertain, Reason: reason}
}

// handleIntent replies 200 to every POST, with the reason for any failure. It
// never logs message text, which is private conversation.
func (g *guard) handleIntent(w http.ResponseWriter, r *http.Request) {
	started := time.Now()
	status := http.StatusOK
	var resp intentResponse
	var tool string

	if r.Method != http.MethodPost {
		status = http.StatusMethodNotAllowed
		resp = notExplicit("not a POST")
	} else {
		req, err := readIntentRequest(r.Body)
		if err != nil {
			resp = notExplicit("error: " + err.Error())
		} else {
			tool = req.Tool
			resp = g.judgeIntent(r.Context(), req)
		}
	}

	body, err := json.Marshal(resp)
	if err != nil {
		// Cannot happen, since judgeIntent refuses NaN, but never fail silently.
		body = []byte(`{"explicit":false,"probability":0,"band":"uncertain","reason":"error: encoding"}`)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(body)

	log.Printf("intent tool=%q explicit=%t band=%s p=%.2f (%s) in %.2fs",
		tool, resp.Explicit, resp.Band, resp.Probability, resp.Reason, time.Since(started).Seconds())
}

// readIntentRequest decodes and validates the request.
func readIntentRequest(body io.Reader) (intentRequest, error) {
	raw, err := io.ReadAll(io.LimitReader(body, maxRequestBytes+1))
	if err != nil {
		return intentRequest{}, fmt.Errorf("unreadable request: %v", err)
	}
	if len(raw) > maxRequestBytes {
		return intentRequest{}, errors.New("request too large")
	}

	var req intentRequest
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		return intentRequest{}, fmt.Errorf("unparseable request: %v", err)
	}
	if dec.More() {
		return intentRequest{}, errors.New("unparseable request: trailing data")
	}

	switch {
	case strings.TrimSpace(req.UserMessage) == "":
		return intentRequest{}, errors.New("user_message is empty")
	case strings.TrimSpace(req.Tool) == "":
		return intentRequest{}, errors.New("tool is empty")
	case len(req.UserMessage) > maxIntentMessageBytes,
		len(req.PreviousAssistantMessage) > maxIntentMessageBytes:
		return intentRequest{}, errors.New("message too large")
	case len(req.Args) > maxIntentArgsBytes:
		return intentRequest{}, errors.New("args too large")
	}
	// Absent and null both mean "no arguments", as in the calibration fixtures.
	if len(req.Args) == 0 || string(req.Args) == "null" {
		req.Args = json.RawMessage("{}")
	}
	return req, nil
}

// judgeIntent asks Jev and places the answer in a band.
func (g *guard) judgeIntent(ctx context.Context, req intentRequest) intentResponse {
	if neverJudgedTools[req.Tool] {
		return notExplicit(fmt.Sprintf("tool %q is never vouched for by intent", req.Tool))
	}
	if g.client == nil {
		return notExplicit("no semantic layer configured")
	}

	ctx, cancel := context.WithTimeout(ctx, intentTimeout)
	defer cancel()
	state := jev.NewIntentState(req.UserMessage, req.PreviousAssistantMessage, req.Tool, req.Args)
	scores, err := g.client.Nouls(ctx, state, jev.IntentQuestions())
	if err != nil {
		return notExplicit(fmt.Sprintf("error: jev call failed: %v", err))
	}
	return intentBand(scores)
}

// intentBand uses the lower of the two probabilities: the person must have asked
// for the action, and the details must match.
func intentBand(scores map[string]float64) intentResponse {
	requested, okR := scores[jev.QIntentRequested]
	details, okD := scores[jev.QIntentDetailsMatch]
	if !okR || !okD || math.IsNaN(requested) || math.IsNaN(details) {
		return notExplicit("error: incomplete answer from jev")
	}

	p := math.Min(requested, details)
	reason := fmt.Sprintf("requested=%.2f details_match=%.2f", requested, details)
	switch {
	case p > jev.IntentYesAbove:
		return intentResponse{Explicit: true, Probability: p, Band: bandYes, Reason: reason}
	case p < jev.IntentNoBelow:
		return intentResponse{Explicit: false, Probability: p, Band: bandNo, Reason: reason}
	default:
		return intentResponse{Explicit: false, Probability: p, Band: bandUncertain, Reason: reason}
	}
}
