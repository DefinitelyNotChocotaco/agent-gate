package policy

import "fmt"

// Verdict is what policy concluded about a command.
type Verdict uint8

const (
	// Escalate means the rules could not settle this command. It is the zero value,
	// so anything unhandled asks a person.
	Escalate Verdict = iota

	// Allow means the command matched a known-safe shape.
	Allow

	// Deny means the command is refused without asking a model.
	Deny
)

// String names the verdict.
func (v Verdict) String() string {
	switch v {
	case Allow:
		return "ALLOW"
	case Deny:
		return "DENY"
	default:
		return "ESCALATE"
	}
}

// Reason identifies which rule produced a decision. Safe to log and test against.
type Reason string

const (
	// ReasonNone is the zero Reason: no rule claimed the command.
	ReasonNone Reason = ""

	// --- Escalation reasons ---

	// ReasonParseFailure: the parser could not understand the input.
	ReasonParseFailure Reason = "parse-failure"

	// ReasonNoProgram: no program to decide about.
	ReasonNoProgram Reason = "no-program"

	// ReasonNotVouched: nothing matched. This is common.
	ReasonNotVouched Reason = "not-vouched"

	// ReasonUnknownEffect: a token the parser did not classify.
	ReasonUnknownEffect Reason = "unknown-token-effect"

	// ReasonMetachar: the command uses a pipe, redirect, or similar.
	ReasonMetachar Reason = "shell-metachar"

	// ReasonFinancialReachable: the command touches a financial record.
	ReasonFinancialReachable Reason = "financial-record-reachable"

	// --- Deny reasons ---

	// ReasonUnresolvedTarget: a destructive command whose target isn't visible.
	ReasonUnresolvedTarget Reason = "unresolved-destructive-target"

	// ReasonSecretPath: the command touches a credential, key, or .env file.
	ReasonSecretPath Reason = "secret-path"

	// ReasonSecretEgress: the command could send a secret off this machine.
	ReasonSecretEgress Reason = "secret-egress"
)

// Decision is policy's conclusion, with the rule that produced it.
type Decision struct {
	Verdict Verdict

	Reason Reason

	// Detail is for logs. Don't match on it.
	Detail string
}

// String renders the decision for logs and test output.
func (d Decision) String() string {
	if d.Detail == "" {
		return fmt.Sprintf("%s(%s)", d.Verdict, d.Reason)
	}
	return fmt.Sprintf("%s(%s: %s)", d.Verdict, d.Reason, d.Detail)
}

func escalate(r Reason, format string, args ...any) Decision {
	return Decision{Verdict: Escalate, Reason: r, Detail: fmt.Sprintf(format, args...)}
}

func allow(r Reason, format string, args ...any) Decision {
	return Decision{Verdict: Allow, Reason: r, Detail: fmt.Sprintf(format, args...)}
}

func deny(r Reason, format string, args ...any) Decision {
	return Decision{Verdict: Deny, Reason: r, Detail: fmt.Sprintf(format, args...)}
}
