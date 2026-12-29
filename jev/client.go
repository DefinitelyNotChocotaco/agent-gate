// Package jev is a client for TypeSafe's System One API. Jev answers typed
// questions with calibrated probabilities instead of text.
//
// This package only asks. The thresholds and verdicts live in the caller.
//
// A missing or invalid answer is an error, never a zero, because zero would read
// as "no risk". Callers must escalate on any error.
package jev

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"
)

// DefaultEndpoint is TypeSafe's System One evaluation endpoint.
const DefaultEndpoint = "https://api.typesafe.ai/v1/systemone"

// DefaultModel is the model alias used when none is configured.
const DefaultModel = "jev-latest"

// DefaultTimeout bounds a single evaluation. They usually take about 0.2s.
const DefaultTimeout = 20 * time.Second

// QuestionType names a System One primitive.
type QuestionType string

const (
	// TypeNoul returns the probability that a condition holds. The gate uses only
	// this type.
	TypeNoul QuestionType = "noul"

	// TypeChoice selects one option from a defined set.
	TypeChoice QuestionType = "choice"

	// TypeScore returns a weighted position on ordered levels.
	TypeScore QuestionType = "score"
)

// Criteria describes each outcome of a Noul, to pin down ambiguous cases.
type Criteria struct {
	True  string `json:"true,omitempty"`
	False string `json:"false,omitempty"`
}

// Question is one typed question about the state.
type Question struct {
	Type         QuestionType `json:"type"`
	Instructions string       `json:"instructions"`
	Criteria     *Criteria    `json:"criteria,omitempty"`
}

// Request is one evaluation: some state, and questions about it.
type Request struct {
	// State is the content under evaluation. A named object lets questions refer to
	// its fields.
	State any `json:"state"`

	// Model is the model alias. Empty means [DefaultModel].
	Model string `json:"model"`

	// Questions are asked in parallel and can't see each other's answers.
	Questions map[string]Question `json:"questions"`
}

// Answer is one question's result. Noul questions fill only Noul.
type Answer struct {
	Type          QuestionType       `json:"type"`
	Noul          *float64           `json:"noul,omitempty"`
	Choice        string             `json:"choice,omitempty"`
	Score         *float64           `json:"score,omitempty"`
	Probabilities map[string]float64 `json:"probabilities,omitempty"`
	Confidence    *float64           `json:"confidence,omitempty"`
}

// Usage reports token consumption for an evaluation.
type Usage struct {
	InputTokens  int `json:"input_tokens"`
	OutputTokens int `json:"output_tokens"`
}

// Response is the API's reply.
type Response struct {
	Model   string            `json:"model"`
	Answers map[string]Answer `json:"answers"`
	Usage   Usage             `json:"usage"`
}

// Client calls the System One API. Construct one with [New].
type Client struct {
	endpoint string
	model    string
	apiKey   string
	http     *http.Client
}

// Option configures a [Client].
type Option func(*Client)

// WithEndpoint overrides the API endpoint, for tests against a local server.
func WithEndpoint(endpoint string) Option {
	return func(c *Client) { c.endpoint = endpoint }
}

// WithModel overrides the model alias.
func WithModel(model string) Option {
	return func(c *Client) {
		if model != "" {
			c.model = model
		}
	}
}

// WithHTTPClient overrides the HTTP client, for tests and custom transports.
func WithHTTPClient(hc *http.Client) Option {
	return func(c *Client) {
		if hc != nil {
			c.http = hc
		}
	}
}

// New returns a Client. A missing key fails here, at startup, rather than during
// an approval.
func New(apiKey string, opts ...Option) (*Client, error) {
	if apiKey == "" {
		return nil, errors.New("jev: API key is required")
	}
	c := &Client{
		endpoint: DefaultEndpoint,
		model:    DefaultModel,
		apiKey:   apiKey,
		http:     &http.Client{Timeout: DefaultTimeout},
	}
	for _, opt := range opts {
		opt(c)
	}
	return c, nil
}

// APIError is a non-2xx response from the API, with the body truncated.
type APIError struct {
	StatusCode int
	Body       string
}

func (e *APIError) Error() string {
	switch e.StatusCode {
	case http.StatusUnauthorized:
		return "jev: 401 unauthorized (invalid or missing API key)"
	case http.StatusUnprocessableEntity:
		return fmt.Sprintf("jev: 422 request rejected: %s", e.Body)
	case http.StatusTooManyRequests:
		return "jev: 429 rate limited"
	case 529:
		return "jev: 529 service overloaded"
	default:
		return fmt.Sprintf("jev: HTTP %d: %s", e.StatusCode, e.Body)
	}
}

// Retryable reports whether the request might succeed if sent again. When a
// person is waiting on an approval, escalating is usually better.
func (e *APIError) Retryable() bool {
	return e.StatusCode == http.StatusTooManyRequests ||
		e.StatusCode == 529 ||
		e.StatusCode >= 500
}

// Evaluate asks every question in req and returns the answers. Any transport
// failure, non-2xx status, or malformed body is an error.
func (c *Client) Evaluate(ctx context.Context, req Request) (*Response, error) {
	if len(req.Questions) == 0 {
		return nil, errors.New("jev: no questions in request")
	}
	if req.Model == "" {
		req.Model = c.model
	}

	body, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("jev: encoding request: %w", err)
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("jev: building request: %w", err)
	}
	httpReq.Header.Set("Authorization", "Bearer "+c.apiKey)
	httpReq.Header.Set("Content-Type", "application/json")

	resp, err := c.http.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("jev: request failed: %w", err)
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("jev: reading response: %w", err)
	}

	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, &APIError{StatusCode: resp.StatusCode, Body: truncate(string(raw), 512)}
	}

	var out Response
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("jev: decoding response: %w", err)
	}
	if out.Answers == nil {
		return nil, errors.New("jev: response contained no answers")
	}
	return &out, nil
}

// Nouls asks yes/no questions and returns their probabilities. Every question
// must have a valid answer.
func (c *Client) Nouls(ctx context.Context, state any, questions map[string]Question) (map[string]float64, error) {
	resp, err := c.Evaluate(ctx, Request{State: state, Questions: questions})
	if err != nil {
		return nil, err
	}

	scores := make(map[string]float64, len(questions))
	for id := range questions {
		answer, present := resp.Answers[id]
		if !present {
			return nil, fmt.Errorf("jev: no answer for question %q", id)
		}
		if answer.Noul == nil {
			return nil, fmt.Errorf("jev: answer for %q has no noul value (type %q)", id, answer.Type)
		}
		// Don't clamp: that would hide a broken response from every threshold.
		if *answer.Noul < 0 || *answer.Noul > 1 {
			return nil, fmt.Errorf("jev: noul for %q out of range: %v", id, *answer.Noul)
		}
		scores[id] = *answer.Noul
	}
	return scores, nil
}

// truncate shortens s to at most n runes, marking that it was cut.
func truncate(s string, n int) string {
	runes := []rune(s)
	if len(runes) <= n {
		return s
	}
	return string(runes[:n]) + "…(truncated)"
}
