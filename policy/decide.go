package policy

import "strings"

// Request is everything policy decides on.
type Request struct {
	// Command is the tokenized command under review.
	Command Command

	// Operator is optional extra configuration.
	Operator Operator
}

// Operator is configuration that can add safe programs. It has no way to remove a
// built-in rule.
type Operator struct {
	// SafePrograms are treated as safe, but still go through every denial and
	// condition below.
	SafePrograms []string
}

// Decide applies the rules in this order, which the tests enforce:
//
//  1. Unparsed input escalates.
//  2. Financial records escalate, even if a denial would also match.
//  3. Hard denials.
//  4. Conditions every allowed command must meet.
//  5. Commands known to be safe are allowed.
//  6. Everything else escalates.
func Decide(req Request) Decision {
	cmd := req.Command

	// 1. Unparsed input. The other fields can't be trusted.
	if cmd.ParseError != "" {
		return escalate(ReasonParseFailure, "%s", cmd.ParseError)
	}
	if strings.TrimSpace(cmd.Program) == "" {
		return escalate(ReasonNoProgram, "no program in command")
	}

	// 2. Financial records.
	if d := checkFinancial(cmd); d.Reason != ReasonNone {
		return d
	}

	// 3. Hard denials.
	if d := checkDeny(cmd); d.Reason != ReasonNone {
		return d
	}

	// 4. Conditions every allowed command must meet.
	if d := vouchable(cmd); d.Reason != ReasonNone {
		return d
	}

	// 5. Commands known to be safe.
	for _, route := range []func(Command) Decision{
		vouchReadOnlyProgram,
		vouchReadOnlyGit,
	} {
		if d := route(cmd); d.Verdict == Allow {
			return d
		} else if d.Reason != ReasonNone {
			// A recognized program that isn't safe here, such as a git
			// subcommand that changes something.
			return d
		}
	}

	// Operator additions come last, so they can't bypass a built-in rule.
	if d := vouchOperatorProgram(cmd, req.Operator); d.Verdict == Allow {
		return d
	}

	// 6. Everything else.
	return escalate(ReasonNotVouched,
		"%s: no vouched shape matched", cmd.Program)
}

// vouchOperatorProgram allows a program the operator declared safe.
func vouchOperatorProgram(cmd Command, op Operator) Decision {
	for _, program := range op.SafePrograms {
		if program == cmd.Program {
			return allow(ReasonNone, "%s declared safe by operator", cmd.Program)
		}
	}
	return Decision{}
}
