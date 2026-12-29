// Package policy holds the fixed rules that settle a command without a model:
// [Deny], [Allow], or [Escalate]. It has no network, clock, or filesystem access,
// so every rule can be tested offline.
//
// Policy allows only what it can show is safe and escalates the rest. A list of
// known-bad commands would miss any shape nobody had thought of.
//
// [Decide] takes a parsed [Command], so quoting tricks are resolved before any
// rule runs. Input that can't be parsed escalates.
package policy

// Effect is what a token does in a command, as classified by the parser.
type Effect uint8

const (
	// EffectUnknown means the parser did not classify this token. It is the zero
	// value, so a forgotten field escalates.
	EffectUnknown Effect = iota

	// EffectLiteral is a value fully visible in the token itself.
	EffectLiteral

	// EffectPath is a filesystem path the command will act on.
	EffectPath

	// EffectFlag is an option name such as `-l` or `--html`.
	EffectFlag

	// EffectUnresolvedVar is a variable or substitution whose value isn't in the
	// command text. Destructive commands that use one are denied.
	EffectUnresolvedVar
)

// String names the effect for decision reasons and test failures.
func (e Effect) String() string {
	switch e {
	case EffectLiteral:
		return "literal"
	case EffectPath:
		return "path"
	case EffectFlag:
		return "flag"
	case EffectUnresolvedVar:
		return "unresolved-var"
	default:
		return "unknown"
	}
}

// Token is one argument with the parser's classification of it.
type Token struct {
	// Text is the resolved text. For EffectUnresolvedVar it is the reference as
	// written (`$VAR`).
	Text string

	// Effect is what this token does. EffectUnknown escalates.
	Effect Effect
}

// Metachar is a shell construct outside the argument list. Any of them blocks an
// automatic allow, because the arguments no longer show everything that happens.
type Metachar uint8

const (
	// MetacharUnknown is the zero value: an unclassified construct.
	MetacharUnknown Metachar = iota

	// MetacharPipe is `|`.
	MetacharPipe

	// MetacharRedirect is `>`, `>>`, or `<`.
	MetacharRedirect

	// MetacharSubstitution is `$(…)` or backticks.
	MetacharSubstitution

	// MetacharChain is `;`, `&&`, `||`, `&`, or a newline between commands.
	MetacharChain

	// MetacharGlob is `*` or `?`. Policy can't see which files it matches.
	MetacharGlob
)

// String names the metachar for decision reasons.
func (m Metachar) String() string {
	switch m {
	case MetacharPipe:
		return "pipe"
	case MetacharRedirect:
		return "redirect"
	case MetacharSubstitution:
		return "substitution"
	case MetacharChain:
		return "chain"
	case MetacharGlob:
		return "glob"
	default:
		return "unknown-metachar"
	}
}

// Command is a parsed command.
type Command struct {
	// Program is the executable name without its path: `/usr/bin/ls` is `ls`.
	Program string

	// Args are the arguments, in order, each classified by the parser.
	Args []Token

	// Metachars are shell constructs found outside Args.
	Metachars []Metachar

	// ParseError, when set, means the parser did not understand the input. Policy
	// escalates and ignores the other fields.
	ParseError string
}

// Unparsed returns a Command for input the parser could not handle.
func Unparsed(reason string) Command {
	if reason == "" {
		// An empty reason would look like a successful parse.
		reason = "unspecified parse failure"
	}
	return Command{ParseError: reason}
}

// Parser turns command text into a [Command]. The implementation lives in
// shellparse, so it can be fuzzed separately.
//
// Implementations must report anything they don't understand with [Unparsed] and
// never guess the value of a variable.
type Parser interface {
	Parse(raw string) Command
}
