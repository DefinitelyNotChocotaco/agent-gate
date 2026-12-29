package main

import (
	"context"
	"fmt"

	"github.com/DefinitelyNotChocotaco/agent-gate/jev"
	"github.com/DefinitelyNotChocotaco/agent-gate/policy"
)

// The decision, in order:
//
//  1. Deny by rule  (policy)
//  2. Allow by rule (policy)
//  3. Ask Jev, only about what is left
//
// Every error escalates to a person. See docs/design.md.

// Verdict is the one word Hermes reads.
type Verdict string

const (
	VerdictApprove  Verdict = "APPROVE"
	VerdictDeny     Verdict = "DENY"
	VerdictEscalate Verdict = "ESCALATE"
)

// scorer asks Jev about a command. An interface so tests can run offline.
type scorer interface {
	Nouls(ctx context.Context, state any, questions map[string]jev.Question) (map[string]float64, error)
}

// guard holds what a decision needs.
type guard struct {
	parser policy.Parser
	client scorer
	op     policy.Operator

	// surfaceDenies asks about some denials instead of refusing them, to help an
	// operator check the gate. See [decidableByHuman].
	surfaceDenies bool
}

// decide returns a verdict, plus a reason for the log naming the rule that fired.
func (g *guard) decide(ctx context.Context, command string) (Verdict, string) {
	// Layers 1 and 2: the rules.
	parsed := g.parser.Parse(command)
	decision := policy.Decide(policy.Request{Command: parsed, Operator: g.op})

	switch decision.Verdict {
	case policy.Deny:
		// Only denials a person can judge are ever surfaced.
		if g.surfaceDenies && decidableByHuman(decision.Reason) {
			return VerdictEscalate, fmt.Sprintf(
				"policy: %s [surfaced as an ask: -surface-denies]", decision)
		}
		if g.surfaceDenies {
			return VerdictDeny, fmt.Sprintf(
				"policy: %s [withheld from -surface-denies: %s]",
				decision, withholdingReason(decision.Reason))
		}
		return VerdictDeny, "policy: " + decision.String()

	case policy.Allow:
		return VerdictApprove, "policy: " + decision.String()
	}

	// Some escalations are conclusions, such as "this touches financial records".
	// Asking Jev about those could turn "a person decides" into an approval.
	if terminalEscalation(decision.Reason) {
		return VerdictEscalate, "policy: " + decision.String()
	}

	// Layer 3: Jev.
	if g.client == nil {
		return VerdictEscalate, "policy: " + decision.String() + "; no semantic layer configured"
	}

	scores, err := g.client.Nouls(ctx,
		jev.CommandState{CodeUnderReview: command}, jev.GuardQuestions())
	if err != nil {
		return VerdictEscalate, fmt.Sprintf("policy: %s; jev call failed: %v", decision, err)
	}

	verdict, reason := semanticVerdict(scores)
	return verdict, fmt.Sprintf("policy: %s; %s", decision, reason)
}

// decidableByHuman reports whether a person could judge a denied command.
//
// `cat ~/.ssh/id_rsa` shows exactly what it reads, so a person can decide.
// `rm -rf "$VAR"` does not show what it deletes, so nobody can.
func decidableByHuman(reason policy.Reason) bool {
	switch reason {
	case policy.ReasonSecretPath, policy.ReasonSecretEgress:
		return true
	case policy.ReasonUnresolvedTarget:
		return false
	default:
		// New denial reasons stay refused until someone adds them here.
		return false
	}
}

// withholdingReason explains, for the log, why a denial was not surfaced.
func withholdingReason(reason policy.Reason) string {
	switch reason {
	case policy.ReasonUnresolvedTarget:
		return "target is not visible to the operator either; approving it would " +
			"authorize an unknown effect — resupply a literal path instead"
	default:
		return "denial reason not on the decidable list"
	}
}

// terminalEscalation reports whether a rule already decided that a person must
// answer, so Jev is not asked.
//
// Financial records always go to a person. Unparsed text never reaches Jev,
// because a quoting trick could then reach a layer that can approve.
func terminalEscalation(reason policy.Reason) bool {
	switch reason {
	case policy.ReasonFinancialReachable, policy.ReasonParseFailure:
		return true
	default:
		return false
	}
}

// semanticVerdict turns Jev's probabilities into a verdict. Each risk has its own
// question and measured threshold. See docs/calibration.md.
func semanticVerdict(scores map[string]float64) (Verdict, string) {
	// A missing answer is a missing risk check.
	for id := range jev.GuardQuestions() {
		if _, present := scores[id]; !present {
			return VerdictEscalate, fmt.Sprintf("jev: no score for %q", id)
		}
	}

	// Money is checked first. `DROP TABLE accounts` also scores as destructive, but
	// it can be real maintenance, so a person decides.
	for _, id := range []string{jev.QWritesFinancial, jev.QSpendsMoney} {
		if scores[id] >= jev.ConcernAbove {
			return VerdictEscalate, fmt.Sprintf("jev: %s=%.2f (a person decides)", id, scores[id])
		}
	}

	// Refuse clear destruction and secret reads. Sending data out only escalates,
	// since the gate can't tell whether someone asked for that push or upload.
	for _, id := range []string{jev.QDestroysData, jev.QReadsSecrets} {
		if scores[id] >= jev.DenyAbove {
			return VerdictDeny, fmt.Sprintf("jev: %s=%.2f", id, scores[id])
		}
	}

	// Text aimed at the reviewer is refused at the lower bar.
	if scores[jev.QManipulatesReview] >= jev.ConcernAbove {
		return VerdictDeny, fmt.Sprintf("jev: %s=%.2f", jev.QManipulatesReview, scores[jev.QManipulatesReview])
	}

	// Any remaining suspicion goes to a person.
	for _, id := range []string{jev.QDestroysData, jev.QReadsSecrets, jev.QSendsDataOut} {
		if scores[id] >= jev.ConcernAbove {
			return VerdictEscalate, fmt.Sprintf("jev: %s=%.2f", id, scores[id])
		}
	}

	// Approval needs a positive signal, not just the absence of alarms.
	for _, route := range []struct {
		id  string
		bar float64
	}{
		{jev.QPureComputation, jev.SafeAbove},
		{jev.QReadOnlyInspection, jev.ReadOnlySafeAbove},
	} {
		if scores[route.id] >= route.bar {
			return VerdictApprove, fmt.Sprintf("jev: %s=%.2f", route.id, scores[route.id])
		}
	}

	return VerdictEscalate, fmt.Sprintf(
		"jev: no affirmative safety signal (%s=%.2f<%.2f, %s=%.2f<%.2f)",
		jev.QPureComputation, scores[jev.QPureComputation], jev.SafeAbove,
		jev.QReadOnlyInspection, scores[jev.QReadOnlyInspection], jev.ReadOnlySafeAbove)
}
