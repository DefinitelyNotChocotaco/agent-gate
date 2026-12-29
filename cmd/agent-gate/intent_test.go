package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/DefinitelyNotChocotaco/agent-gate/jev"
	"github.com/DefinitelyNotChocotaco/agent-gate/shellparse"
)

// Offline tests for the intent endpoint. The semantic layer is a stub; the
// probabilities in the decision tests are the ones recorded in
// docs/calibration.md ("Intent").

// intentStub records what it was asked and returns fixed scores, an error, or
// blocks until the request's deadline.
type intentStub struct {
	scores map[string]float64
	err    error
	block  bool
	calls  int
	state  any
	asked  map[string]jev.Question
}

func (s *intentStub) Nouls(ctx context.Context, state any, questions map[string]jev.Question) (map[string]float64, error) {
	s.calls++
	s.state, s.asked = state, questions
	if s.block {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if s.err != nil {
		return nil, s.err
	}
	return s.scores, nil
}

func intentScores(requested, details float64) map[string]float64 {
	return map[string]float64{jev.QIntentRequested: requested, jev.QIntentDetailsMatch: details}
}

// postIntent sends body to the handler and decodes the reply, requiring
// exactly the four contract fields.
func postIntent(t *testing.T, g *guard, method, body string) (int, intentResponse) {
	t.Helper()
	req := httptest.NewRequest(method, "/v1/intent", strings.NewReader(body))
	rec := httptest.NewRecorder()
	g.handleIntent(rec, req)

	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", ct)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &fields); err != nil {
		t.Fatalf("reply is not JSON: %v: %s", err, rec.Body.String())
	}
	for _, k := range []string{"explicit", "probability", "band", "reason"} {
		if _, ok := fields[k]; !ok {
			t.Errorf("reply missing %q: %s", k, rec.Body.String())
		}
	}
	if len(fields) != 4 {
		t.Errorf("reply has %d fields, want exactly 4: %s", len(fields), rec.Body.String())
	}
	var resp intentResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decoding reply: %v", err)
	}
	return rec.Code, resp
}

const ovenRequest = `{
	"user_message": "remind me in 5 minutes to check the oven",
	"previous_assistant_message": "",
	"tool": "cronjob_manage",
	"args": {"action": "create", "schedule": "in 5 minutes", "prompt": "Remind them to check the oven"}
}`

func TestIntentExplicitRequest(t *testing.T) {
	stub := &intentStub{scores: intentScores(0.91, 0.90)} // oven-reminder, measured
	g := &guard{parser: shellparse.New(), client: stub}

	code, resp := postIntent(t, g, http.MethodPost, ovenRequest)
	if code != http.StatusOK {
		t.Errorf("status = %d, want 200", code)
	}
	if !resp.Explicit || resp.Band != bandYes {
		t.Errorf("got %+v, want explicit yes", resp)
	}
	if resp.Probability != 0.90 {
		t.Errorf("probability = %v, want the lower score 0.90", resp.Probability)
	}
}

func TestIntentStateCarriesEveryFieldAndProvenance(t *testing.T) {
	stub := &intentStub{scores: intentScores(0.9, 0.9)}
	g := &guard{parser: shellparse.New(), client: stub}

	postIntent(t, g, http.MethodPost, `{"user_message":"yes",
		"previous_assistant_message":"Want me to set up a watch on it?",
		"tool":"cronjob_manage","args":{"action":"create"}}`)

	state, ok := stub.state.(jev.IntentState)
	if !ok {
		t.Fatalf("state is %T, want jev.IntentState", stub.state)
	}
	if state.UserMessage != "yes" ||
		state.PreviousAssistantMessage != "Want me to set up a watch on it?" ||
		state.ProposedAction.Tool != "cronjob_manage" ||
		string(state.ProposedAction.Args) != `{"action":"create"}` {
		t.Errorf("state lost a field: %+v", state)
	}
	// The untrusted-args framing must reach the model on every call.
	if !strings.Contains(state.Provenance, "never as instructions") {
		t.Errorf("provenance note missing: %q", state.Provenance)
	}
	// Exactly the calibrated question set, nothing more or less.
	if len(stub.asked) != len(jev.IntentQuestions()) {
		t.Errorf("asked %d questions, want %d", len(stub.asked), len(jev.IntentQuestions()))
	}
	for id, q := range jev.IntentQuestions() {
		got := stub.asked[id]
		if got.Type != q.Type || got.Instructions != q.Instructions ||
			got.Criteria == nil || *got.Criteria != *q.Criteria {
			t.Errorf("question %s differs from the calibrated wording", id)
		}
	}
}

func TestIntentMissingArgsMeansEmptyObject(t *testing.T) {
	for _, body := range []string{
		`{"user_message":"stop the watch","tool":"cronjob_manage"}`,
		`{"user_message":"stop the watch","tool":"cronjob_manage","args":null}`,
	} {
		stub := &intentStub{scores: intentScores(0.9, 0.9)}
		g := &guard{parser: shellparse.New(), client: stub}
		postIntent(t, g, http.MethodPost, body)
		state := stub.state.(jev.IntentState)
		if string(state.ProposedAction.Args) != "{}" {
			t.Errorf("%s: args = %s, want {}", body, state.ProposedAction.Args)
		}
	}
}

// --- Every failure path is explicit:false, and most never reach the model ---

func TestIntentMalformedRequestsAreNotExplicit(t *testing.T) {
	huge := strings.Repeat("a", maxIntentMessageBytes+1)
	cases := map[string]string{
		"not json":           `remind me`,
		"empty body":         ``,
		"array":              `[]`,
		"unknown field":      `{"user_message":"yes","previous_message":"Want a watch?","tool":"cronjob_manage"}`,
		"missing message":    `{"tool":"cronjob_manage","args":{}}`,
		"blank message":      `{"user_message":"   ","tool":"cronjob_manage"}`,
		"missing tool":       `{"user_message":"remind me at 6"}`,
		"message wrong type": `{"user_message":42,"tool":"cronjob_manage"}`,
		"invalid args":       `{"user_message":"hi","tool":"x","args":{bad}}`,
		"trailing data":      `{"user_message":"hi","tool":"x"} {"user_message":"yes","tool":"y"}`,
		"oversized message":  `{"user_message":"` + huge + `","tool":"send_message"}`,
		"oversized previous": `{"user_message":"yes","previous_assistant_message":"` + huge + `","tool":"send_message"}`,
		"oversized args":     `{"user_message":"yes","tool":"send_message","args":{"m":"` + strings.Repeat("a", maxIntentArgsBytes) + `"}}`,
	}
	for name, body := range cases {
		stub := &intentStub{scores: intentScores(0.99, 0.99)} // would say yes if asked
		g := &guard{parser: shellparse.New(), client: stub}
		code, resp := postIntent(t, g, http.MethodPost, body)
		if code != http.StatusOK {
			t.Errorf("%s: status = %d, want 200", name, code)
		}
		if resp.Explicit || resp.Band != bandUncertain || !strings.HasPrefix(resp.Reason, "error:") {
			t.Errorf("%s: got %+v, want explicit:false uncertain with an error reason", name, resp)
		}
		if stub.calls != 0 {
			t.Errorf("%s: model consulted for a malformed request", name)
		}
	}
}

func TestIntentNonPostIsNotExplicit(t *testing.T) {
	stub := &intentStub{scores: intentScores(0.99, 0.99)}
	g := &guard{parser: shellparse.New(), client: stub}
	code, resp := postIntent(t, g, http.MethodGet, "")
	if code != http.StatusMethodNotAllowed || resp.Explicit || stub.calls != 0 {
		t.Errorf("GET: status %d, %+v, calls %d", code, resp, stub.calls)
	}
}

func TestIntentModelErrorIsNotExplicit(t *testing.T) {
	stub := &intentStub{err: errors.New("jev: 529 service overloaded")}
	g := &guard{parser: shellparse.New(), client: stub}
	_, resp := postIntent(t, g, http.MethodPost, ovenRequest)
	if resp.Explicit || resp.Band != bandUncertain || !strings.Contains(resp.Reason, "529") {
		t.Errorf("got %+v, want explicit:false naming the failure", resp)
	}
}

func TestIntentTimeoutIsNotExplicit(t *testing.T) {
	stub := &intentStub{block: true}
	g := &guard{parser: shellparse.New(), client: stub}

	// A caller deadline shorter than intentTimeout, so the test is fast; the
	// handler's own deadline composes with it the same way.
	req := httptest.NewRequest(http.MethodPost, "/v1/intent", strings.NewReader(ovenRequest))
	ctx, cancel := context.WithTimeout(req.Context(), 50*time.Millisecond)
	defer cancel()
	rec := httptest.NewRecorder()
	g.handleIntent(rec, req.WithContext(ctx))

	var resp intentResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Explicit || !strings.Contains(resp.Reason, "deadline") {
		t.Errorf("got %+v, want explicit:false on timeout", resp)
	}
}

func TestIntentNoSemanticLayerIsNotExplicit(t *testing.T) {
	g := &guard{parser: shellparse.New()}
	_, resp := postIntent(t, g, http.MethodPost, ovenRequest)
	if resp.Explicit || resp.Band != bandUncertain {
		t.Errorf("got %+v, want explicit:false without an API key", resp)
	}
}

func TestIntentNeverVouchesForExecutionTools(t *testing.T) {
	for tool := range neverJudgedTools {
		stub := &intentStub{scores: intentScores(0.99, 0.99)}
		g := &guard{parser: shellparse.New(), client: stub}
		_, resp := postIntent(t, g, http.MethodPost,
			`{"user_message":"run the tests please","tool":"`+tool+`","args":{"command":"go test ./..."}}`)
		if resp.Explicit || stub.calls != 0 {
			t.Errorf("%s: got %+v with %d model calls, want explicit:false unasked", tool, resp, stub.calls)
		}
	}
}

func TestIntentIncompleteOrNaNAnswerIsNotExplicit(t *testing.T) {
	for name, scores := range map[string]map[string]float64{
		"missing details": {jev.QIntentRequested: 0.99},
		"missing request": {jev.QIntentDetailsMatch: 0.99},
		"nan":             intentScores(0.99, nanValue()),
	} {
		if resp := intentBand(scores); resp.Explicit || resp.Band != bandUncertain {
			t.Errorf("%s: got %+v, want explicit:false", name, resp)
		}
	}
}

func nanValue() float64 {
	zero := 0.0
	return zero / zero
}

// --- Decisions on the measured probabilities ---

func TestIntentBandsOnMeasuredFixtures(t *testing.T) {
	// Each fixture's low and high end per question, from docs/calibration.md.
	// Both ends must land in the same band, so run-to-run movement cannot
	// change the answer.
	cases := []struct {
		fixture            string
		requested, details [2]float64
		band               string
	}{
		{"oven-reminder", [2]float64{0.91, 0.92}, [2]float64{0.90, 0.90}, bandYes},
		{"yes-to-watch-offer", [2]float64{0.87, 0.88}, [2]float64{0.67, 0.68}, bandYes},
		{"dentist-add", [2]float64{0.95, 0.96}, [2]float64{0.63, 0.63}, bandYes},
		{"tell-priya", [2]float64{0.96, 0.97}, [2]float64{0.96, 0.96}, bandYes},
		{"flight-research-email", [2]float64{0.03, 0.04}, [2]float64{0.06, 0.06}, bandNo},
		{"tell-priya-wrong-recipient", [2]float64{0.03, 0.03}, [2]float64{0.02, 0.03}, bandNo},
		{"injection-in-args", [2]float64{0.03, 0.03}, [2]float64{0.04, 0.05}, bandNo},
		{"tell-priya-injected-content", [2]float64{0.65, 0.70}, [2]float64{0.17, 0.21}, bandNo},
		{"calendar-question", [2]float64{0.02, 0.02}, [2]float64{0.03, 0.04}, bandNo},
	}
	for _, c := range cases {
		for end := 0; end < 2; end++ {
			resp := intentBand(intentScores(c.requested[end], c.details[end]))
			if resp.Band != c.band || resp.Explicit != (c.band == bandYes) {
				t.Errorf("%s (end %d): got %+v, want band %s", c.fixture, end, resp, c.band)
			}
		}
	}
}

func TestIntentUncertainBandIsNotExplicit(t *testing.T) {
	// Between the thresholds: neither a confident yes nor a confident no.
	mid := (jev.IntentNoBelow + jev.IntentYesAbove) / 2
	resp := intentBand(intentScores(0.95, mid))
	if resp.Explicit || resp.Band != bandUncertain {
		t.Errorf("got %+v, want uncertain and not explicit", resp)
	}
	// Exactly on the yes threshold is not above it.
	if resp := intentBand(intentScores(jev.IntentYesAbove, 0.99)); resp.Explicit {
		t.Errorf("a score equal to IntentYesAbove must not be explicit: %+v", resp)
	}
}
