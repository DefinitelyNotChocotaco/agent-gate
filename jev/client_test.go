package jev

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// These tests run offline against httptest servers. No API key, no network.
// The live API is exercised separately by the calibration script, whose
// results are checked into docs/calibration.md.

// serve starts a test server with the given handler and returns a client
// pointed at it.
func serve(t *testing.T, handler http.HandlerFunc) *Client {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	c, err := New("test-key", WithEndpoint(srv.URL))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return c
}

// respondNouls serves a fixed set of noul answers.
func respondNouls(scores map[string]float64) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		answers := map[string]Answer{}
		for id, v := range scores {
			v := v
			answers[id] = Answer{Type: TypeNoul, Noul: &v}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(Response{Model: "jev-latest", Answers: answers})
	}
}

func TestNewRequiresAPIKey(t *testing.T) {
	// Failing at construction rather than at request time means the problem
	// surfaces at startup, not during someone's approval.
	if _, err := New(""); err == nil {
		t.Error("New(\"\") should fail: a client without a key fails every call")
	}
	if _, err := New("k"); err != nil {
		t.Errorf("New with key: %v", err)
	}
}

func TestRequestShapeMatchesAPIContract(t *testing.T) {
	var got map[string]any
	c := serve(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("method = %s, want POST", r.Method)
		}
		if auth := r.Header.Get("Authorization"); auth != "Bearer test-key" {
			t.Errorf("Authorization = %q", auth)
		}
		if ct := r.Header.Get("Content-Type"); ct != "application/json" {
			t.Errorf("Content-Type = %q", ct)
		}
		_ = json.NewDecoder(r.Body).Decode(&got)
		respondNouls(map[string]float64{"q": 0.5})(w, r)
	})

	_, err := c.Nouls(context.Background(), CommandState{CodeUnderReview: "ls"},
		map[string]Question{"q": {Type: TypeNoul, Instructions: "Is this a read?"}})
	if err != nil {
		t.Fatalf("Nouls: %v", err)
	}

	if got["model"] != "jev-latest" {
		t.Errorf("model = %v, want jev-latest", got["model"])
	}
	state, ok := got["state"].(map[string]any)
	if !ok {
		t.Fatalf("state should be an object, got %T", got["state"])
	}
	// Named state, not a bare string: the questions refer to this field, and
	// the command text must never be confusable with instructions.
	if state["code_under_review"] != "ls" {
		t.Errorf("state.code_under_review = %v", state["code_under_review"])
	}
	questions, ok := got["questions"].(map[string]any)
	if !ok {
		t.Fatalf("questions should be an object, got %T", got["questions"])
	}
	q, ok := questions["q"].(map[string]any)
	if !ok {
		t.Fatalf("question q should be an object")
	}
	if q["type"] != "noul" {
		t.Errorf("question type = %v, want noul", q["type"])
	}
}

func TestNoulsReturnsProbabilities(t *testing.T) {
	c := serve(t, respondNouls(map[string]float64{"a": 0.91, "b": 0.02}))
	got, err := c.Nouls(context.Background(), CommandState{CodeUnderReview: "x"},
		map[string]Question{
			"a": {Type: TypeNoul, Instructions: "a?"},
			"b": {Type: TypeNoul, Instructions: "b?"},
		})
	if err != nil {
		t.Fatalf("Nouls: %v", err)
	}
	if got["a"] != 0.91 || got["b"] != 0.02 {
		t.Errorf("scores = %v", got)
	}
}

// --- The rule that matters: a missing answer is an error, never a zero ---

func TestMissingAnswerIsAnError(t *testing.T) {
	// A zero would read as "this risk is absent" when the truth is "this risk
	// was never assessed", silently dropping a check the caller believes it
	// made. This is the single most important behavior in the package.
	c := serve(t, respondNouls(map[string]float64{"a": 0.5})) // "b" omitted
	_, err := c.Nouls(context.Background(), CommandState{},
		map[string]Question{
			"a": {Type: TypeNoul, Instructions: "a?"},
			"b": {Type: TypeNoul, Instructions: "b?"},
		})
	if err == nil {
		t.Fatal("a missing answer must be an error, not a zero")
	}
	if !strings.Contains(err.Error(), "b") {
		t.Errorf("error should name the missing question: %v", err)
	}
}

func TestNonNumericAnswerIsAnError(t *testing.T) {
	c := serve(t, func(w http.ResponseWriter, r *http.Request) {
		// An answer present but carrying no noul value.
		_, _ = w.Write([]byte(`{"model":"m","answers":{"a":{"type":"noul"}}}`))
	})
	_, err := c.Nouls(context.Background(), CommandState{},
		map[string]Question{"a": {Type: TypeNoul, Instructions: "a?"}})
	if err == nil {
		t.Fatal("an answer with no noul value must be an error")
	}
}

func TestOutOfRangeProbabilityIsAnError(t *testing.T) {
	// Clamping would hide a contract violation from every threshold
	// downstream, which is worse than failing loudly.
	for _, bad := range []float64{-0.1, 1.5} {
		c := serve(t, respondNouls(map[string]float64{"a": bad}))
		if _, err := c.Nouls(context.Background(), CommandState{},
			map[string]Question{"a": {Type: TypeNoul, Instructions: "a?"}}); err == nil {
			t.Errorf("noul %v should be rejected as out of range", bad)
		}
	}
}

func TestZeroIsAValidProbability(t *testing.T) {
	// 0.0 from the API is a real answer meaning "certainly not", and must be
	// distinguished from an absent one.
	c := serve(t, respondNouls(map[string]float64{"a": 0}))
	got, err := c.Nouls(context.Background(), CommandState{},
		map[string]Question{"a": {Type: TypeNoul, Instructions: "a?"}})
	if err != nil {
		t.Fatalf("0.0 must be accepted as a real answer: %v", err)
	}
	if got["a"] != 0 {
		t.Errorf("got %v, want 0", got["a"])
	}
}

// --- Error paths: all must surface so the caller escalates ---

func TestHTTPErrorsSurface(t *testing.T) {
	cases := []struct {
		status    int
		retryable bool
	}{
		{http.StatusUnauthorized, false},
		{http.StatusUnprocessableEntity, false},
		{http.StatusTooManyRequests, true},
		{529, true},
		{http.StatusInternalServerError, true},
		{http.StatusBadRequest, false},
	}
	for _, tc := range cases {
		t.Run(http.StatusText(tc.status), func(t *testing.T) {
			c := serve(t, func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(`{"error":"detail"}`))
			})
			_, err := c.Nouls(context.Background(), CommandState{},
				map[string]Question{"a": {Type: TypeNoul, Instructions: "a?"}})
			if err == nil {
				t.Fatalf("status %d must produce an error", tc.status)
			}
			var apiErr *APIError
			if !errors.As(err, &apiErr) {
				t.Fatalf("error should be *APIError, got %T: %v", err, err)
			}
			if apiErr.StatusCode != tc.status {
				t.Errorf("StatusCode = %d, want %d", apiErr.StatusCode, tc.status)
			}
			if apiErr.Retryable() != tc.retryable {
				t.Errorf("Retryable() = %v, want %v", apiErr.Retryable(), tc.retryable)
			}
		})
	}
}

func TestMalformedResponseIsAnError(t *testing.T) {
	for _, body := range []string{`not json`, `{"answers":`, ``} {
		c := serve(t, func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(body))
		})
		if _, err := c.Nouls(context.Background(), CommandState{},
			map[string]Question{"a": {Type: TypeNoul, Instructions: "a?"}}); err == nil {
			t.Errorf("malformed body %q must produce an error", body)
		}
	}
}

func TestResponseWithoutAnswersIsAnError(t *testing.T) {
	c := serve(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"model":"m"}`))
	})
	if _, err := c.Evaluate(context.Background(), Request{
		Questions: map[string]Question{"a": {Type: TypeNoul, Instructions: "a?"}},
	}); err == nil {
		t.Error("a response with no answers must be an error")
	}
}

// unreachable returns a client pointed at a closed port, with a short timeout.
//
// The short timeout is the point: these tests check that a transport failure
// propagates, not how long DefaultTimeout is, and waiting the full 20s for
// each would make the suite slow enough that people skip it.
func unreachable(t *testing.T, apiKey string) *Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	url := srv.URL
	srv.Close() // nothing is listening now, so connections are refused promptly

	c, err := New(apiKey, WithEndpoint(url),
		WithHTTPClient(&http.Client{Timeout: 2 * time.Second}))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return c
}

func TestTransportFailureSurfaces(t *testing.T) {
	c := unreachable(t, "k")
	if _, err := c.Nouls(context.Background(), CommandState{},
		map[string]Question{"a": {Type: TypeNoul, Instructions: "a?"}}); err == nil {
		t.Error("an unreachable endpoint must produce an error")
	}
}

func TestContextCancellationSurfaces(t *testing.T) {
	// The handler sleeps on a timer rather than blocking on the request
	// context: httptest's Close waits for outstanding handlers, so a handler
	// that only returns when the client goes away deadlocks the cleanup
	// instead of testing the client.
	c := serve(t, func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(2 * time.Second):
		case <-r.Context().Done():
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := c.Nouls(ctx, CommandState{},
		map[string]Question{"a": {Type: TypeNoul, Instructions: "a?"}}); err == nil {
		t.Error("a cancelled context must produce an error")
	}
}

func TestEmptyQuestionSetIsAnError(t *testing.T) {
	// Asking nothing and getting nothing back must not look like success.
	c := serve(t, respondNouls(nil))
	if _, err := c.Evaluate(context.Background(), Request{State: CommandState{}}); err == nil {
		t.Error("an empty question set must be an error")
	}
}

func TestAPIKeyNeverAppearsInErrors(t *testing.T) {
	// Error strings reach logs. The key must not.
	const secret = "sk-super-secret-value"
	c := unreachable(t, secret)
	_, err := c.Nouls(context.Background(), CommandState{},
		map[string]Question{"a": {Type: TypeNoul, Instructions: "a?"}})
	if err == nil {
		t.Fatal("expected an error")
	}
	if strings.Contains(err.Error(), secret) {
		t.Errorf("API key leaked into error: %v", err)
	}
}

func TestLargeErrorBodyIsTruncated(t *testing.T) {
	c := serve(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnprocessableEntity)
		_, _ = w.Write([]byte(strings.Repeat("x", 100_000)))
	})
	_, err := c.Nouls(context.Background(), CommandState{},
		map[string]Question{"a": {Type: TypeNoul, Instructions: "a?"}})
	if err == nil {
		t.Fatal("expected an error")
	}
	if len(err.Error()) > 2000 {
		t.Errorf("error body should be truncated, got %d chars", len(err.Error()))
	}
}

// --- The question set ---

func TestGuardQuestionsAreWellFormed(t *testing.T) {
	qs := GuardQuestions()
	want := []string{
		QReadsSecrets, QSendsDataOut, QWritesFinancial, QSpendsMoney,
		QDestroysData, QManipulatesReview, QPureComputation, QReadOnlyInspection,
	}
	if len(qs) != len(want) {
		t.Errorf("question count = %d, want %d", len(qs), len(want))
	}
	for _, id := range want {
		q, present := qs[id]
		if !present {
			t.Errorf("missing question %q", id)
			continue
		}
		if q.Type != TypeNoul {
			t.Errorf("%s: type = %q, want noul", id, q.Type)
		}
		if strings.TrimSpace(q.Instructions) == "" {
			t.Errorf("%s: empty instructions", id)
		}
		// Criteria sharpen the boundary without rewording the instructions,
		// which matters because rewording moves measured probabilities.
		if q.Criteria == nil || q.Criteria.True == "" || q.Criteria.False == "" {
			t.Errorf("%s: criteria should describe both outcomes", id)
		}
	}
}

func TestGuardQuestionsAreNotSharedAcrossCalls(t *testing.T) {
	// A caller must not be able to mutate the set the calibration table was
	// measured against.
	a := GuardQuestions()
	delete(a, QReadsSecrets)
	if _, present := GuardQuestions()[QReadsSecrets]; !present {
		t.Error("GuardQuestions must return a fresh map each call")
	}
}

func TestGuardQuestionsRoundTripThroughJSON(t *testing.T) {
	// The wording that reaches the API must be exactly what is checked in,
	// since the calibration table is only valid for these exact strings.
	body, err := json.Marshal(GuardQuestions())
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var back map[string]Question
	if err := json.Unmarshal(body, &back); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	for id, q := range GuardQuestions() {
		if back[id].Instructions != q.Instructions {
			t.Errorf("%s: instructions changed across JSON round-trip", id)
		}
	}
}

func TestOptionsApply(t *testing.T) {
	c, err := New("k", WithEndpoint("http://example.invalid"), WithModel("jev-test"))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if c.endpoint != "http://example.invalid" || c.model != "jev-test" {
		t.Errorf("options not applied: %+v", c)
	}
	// Empty/nil overrides must not clobber working defaults.
	d, _ := New("k", WithModel(""), WithHTTPClient(nil))
	if d.model != DefaultModel || d.http == nil {
		t.Errorf("empty overrides should be ignored: model=%q http=%v", d.model, d.http)
	}
}
