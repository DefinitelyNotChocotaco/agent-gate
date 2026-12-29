// Package shellparse turns command text into a [policy.Command].
//
// It never guesses. Anything it doesn't fully understand becomes
// [policy.Unparsed], and values it can't see, such as `$VAR` or `$(cmd)`, are
// marked [policy.EffectUnresolvedVar].
package shellparse

import (
	"strings"
	"unicode"

	"github.com/DefinitelyNotChocotaco/agent-gate/policy"
)

// Parser implements [policy.Parser]. It holds no state.
type Parser struct{}

// New returns a Parser.
func New() Parser { return Parser{} }

// prefixWrappers run another program. They are unwrapped, so `sudo rm -rf /` is
// judged as `rm`.
var prefixWrappers = map[string]struct{}{
	"env": {}, "sudo": {}, "doas": {}, "nice": {}, "ionice": {},
	"nohup": {}, "time": {}, "timeout": {}, "stdbuf": {}, "setsid": {},
	"xargs": {}, "command": {}, "exec": {}, "eval": {}, "watch": {},
}

// wrapperBlocks change the authority or shape of what runs, so they always block
// an automatic allow.
var wrapperBlocks = map[string]struct{}{
	"sudo": {}, "doas": {}, "eval": {}, "exec": {}, "xargs": {}, "command": {},
}

// Parse turns command text into a [policy.Command], or [policy.Unparsed].
func (Parser) Parse(raw string) policy.Command {
	if strings.TrimSpace(raw) == "" {
		return policy.Unparsed("empty command")
	}

	// A NUL byte can't appear in a real argument.
	if strings.ContainsRune(raw, '\x00') {
		return policy.Unparsed("NUL byte in command text")
	}

	fields, metachars, err := scan(raw)
	if err != "" {
		return policy.Unparsed(err)
	}
	if len(fields) == 0 {
		return policy.Unparsed("no program in command text")
	}

	// Unwrap to find the program that actually runs.
	blocked := false
	for len(fields) > 1 {
		// Refused below.
		if fields[0].expands || fields[0].glob {
			break
		}
		program := stripPathPrefix(fields[0].text)
		if _, isWrapper := prefixWrappers[program]; !isWrapper {
			break
		}
		if _, blocks := wrapperBlocks[program]; blocks {
			blocked = true
		}
		rest := fields[1:]
		// Skip VAR=value assignments for the wrapper.
		for len(rest) > 0 && isAssignment(rest[0]) {
			rest = rest[1:]
		}
		// Whether an option takes a value depends on the wrapper: in `nice -n 10
		// ls`, skipping only `-n` would make "10" the program. Refuse instead.
		if len(rest) > 0 && strings.HasPrefix(rest[0].text, "-") && rest[0].text != "-" {
			return policy.Unparsed("wrapper " + program + " carries options; wrapped program is ambiguous")
		}
		if len(rest) == 0 {
			return policy.Unparsed("wrapper " + program + " with no wrapped program")
		}
		fields = rest
	}

	// The program name must be fully visible. Fuzzing found that `"$0\ls"` was
	// once read as `ls`.
	if fields[0].expands {
		return policy.Unparsed("program name contains an unresolved expansion")
	}
	if fields[0].glob {
		return policy.Unparsed("program name contains a glob")
	}

	cmd := policy.Command{
		Program:   stripPathPrefix(fields[0].text),
		Metachars: metachars,
	}
	if cmd.Program == "" {
		return policy.Unparsed("empty program name")
	}

	for _, f := range fields[1:] {
		cmd.Args = append(cmd.Args, classify(f))
	}

	// Any metachar blocks a vouch, so `sudo ls` can't be allowed like `ls`.
	if blocked {
		cmd.Metachars = append(cmd.Metachars, policy.MetacharUnknown)
	}

	return cmd
}

// field is one token as scanned, with what the scanner learned about it.
type field struct {
	text string

	// quoted means part of this token was quoted.
	quoted bool

	// expands means the token contains a variable or substitution.
	expands bool

	// glob means the token contains an unquoted wildcard.
	glob bool
}

// scan splits command text into fields, resolves quotes and escapes, and collects
// shell operators. A non-empty error string means it could not.
func scan(raw string) (fields []field, metachars []policy.Metachar, errReason string) {
	var (
		cur     strings.Builder
		have    bool // a token is in progress, even if currently empty ("" is a real arg)
		quoted  bool
		expands bool
		glob    bool
	)
	seen := map[policy.Metachar]bool{}

	addMetachar := func(m policy.Metachar) {
		if !seen[m] {
			seen[m] = true
			metachars = append(metachars, m)
		}
	}
	flush := func() {
		if have {
			fields = append(fields, field{text: cur.String(), quoted: quoted, expands: expands, glob: glob})
			cur.Reset()
			have, quoted, expands, glob = false, false, false, false
		}
	}

	runes := []rune(raw)
	// Found once, since rescanning at every newline would be quadratic.
	lastNonSpace := -1
	for j := len(runes) - 1; j >= 0; j-- {
		if !unicode.IsSpace(runes[j]) {
			lastNonSpace = j
			break
		}
	}
	for i := 0; i < len(runes); i++ {
		c := runes[i]

		switch c {
		case ' ', '\t':
			flush()

		case '\n':
			// A newline between commands works like `;`. Bash does not split on \r.
			flush()
			if len(fields) > 0 && lastNonSpace > i {
				addMetachar(policy.MetacharChain)
			}

		case '\\':
			if i+1 >= len(runes) {
				return nil, nil, "trailing backslash"
			}
			i++
			if runes[i] == '\n' {
				// Line continuation: the shell removes both characters, so
				// `~/.ss\⏎h` is `~/.ssh`.
				continue
			}
			cur.WriteRune(runes[i])
			have, quoted = true, true

		case '\'':
			// Nothing expands inside single quotes.
			end := indexRune(runes, i+1, '\'')
			if end < 0 {
				return nil, nil, "unterminated single quote"
			}
			cur.WriteString(string(runes[i+1 : end]))
			have, quoted = true, true
			i = end

		case '"':
			// Double quotes still allow expansion.
			end := indexUnescaped(runes, i+1, '"')
			if end < 0 {
				return nil, nil, "unterminated double quote"
			}
			inner := runes[i+1 : end]
			if containsExpansion(inner) {
				expands = true
			}
			cur.WriteString(unescapeDouble(inner))
			have, quoted = true, true
			i = end

		case '`':
			// Command substitution.
			end := indexRune(runes, i+1, '`')
			if end < 0 {
				return nil, nil, "unterminated backtick substitution"
			}
			cur.WriteString(string(runes[i : end+1]))
			have, expands = true, true
			addMetachar(policy.MetacharSubstitution)
			i = end

		case '$':
			if i+1 < len(runes) && runes[i+1] == '(' {
				end := matchParen(runes, i+1)
				if end < 0 {
					return nil, nil, "unterminated $( substitution"
				}
				cur.WriteString(string(runes[i : end+1]))
				have, expands = true, true
				addMetachar(policy.MetacharSubstitution)
				i = end
				break
			}
			// A variable reference. The body of `${...}` is never interpreted.
			ref, next := scanVarRef(runes, i)
			if ref == "" {
				return nil, nil, "bare $ in command text"
			}
			cur.WriteString(ref)
			have, expands = true, true
			i = next

		case '|':
			flush()
			if i+1 < len(runes) && runes[i+1] == '|' {
				addMetachar(policy.MetacharChain)
				i++
			} else {
				addMetachar(policy.MetacharPipe)
			}

		case '&':
			flush()
			if i+1 < len(runes) && runes[i+1] == '&' {
				i++
			}
			addMetachar(policy.MetacharChain)

		case ';':
			flush()
			addMetachar(policy.MetacharChain)

		case '>', '<':
			flush()
			addMetachar(policy.MetacharRedirect)
			// Consume the second character of `>>`, `>&`, `<&`.
			if i+1 < len(runes) && (runes[i+1] == '>' || runes[i+1] == '&') {
				i++
			}

		case '*', '?':
			cur.WriteRune(c)
			have, glob = true, true
			addMetachar(policy.MetacharGlob)

		case '(', ')':
			return nil, nil, "unsupported shell grouping construct"

		case '{', '}':
			return nil, nil, "unsupported brace construct"

		default:
			cur.WriteRune(c)
			have = true
		}
	}
	flush()

	// Drop leading VAR=value assignments. They are environment, not the program.
	for len(fields) > 0 && isAssignment(fields[0]) {
		fields = fields[1:]
	}

	return fields, metachars, ""
}

// classify turns a scanned field into a policy token.
func classify(f field) policy.Token {
	// The value isn't visible in the text.
	if f.expands {
		return policy.Token{Text: f.text, Effect: policy.EffectUnresolvedVar}
	}

	// Neither is the set of files a glob matches.
	if f.glob {
		return policy.Token{Text: f.text, Effect: policy.EffectUnresolvedVar}
	}

	// A quoted leading dash is a value, not an option.
	if !f.quoted && strings.HasPrefix(f.text, "-") && f.text != "-" {
		return policy.Token{Text: f.text, Effect: policy.EffectFlag}
	}

	if looksLikePath(f.text) {
		return policy.Token{Text: f.text, Effect: policy.EffectPath}
	}

	return policy.Token{Text: f.text, Effect: policy.EffectLiteral}
}

// looksLikePath reports whether a token names a file. It is generous: a false
// match costs an escalation, while a missed one could skip a secret check.
func looksLikePath(text string) bool {
	if text == "" {
		return false
	}
	// curl's `@file` syntax.
	if strings.HasPrefix(text, "@") {
		return true
	}
	if strings.ContainsAny(text, "/\\") {
		return true
	}
	if strings.HasPrefix(text, "~") || strings.HasPrefix(text, ".") {
		return true
	}
	// A dotted tail that looks like a filename extension.
	if i := strings.LastIndex(text, "."); i > 0 && i < len(text)-1 {
		return !strings.ContainsAny(text[i+1:], " =:")
	}
	// Bare words such as `build` or `accounts` are often files. Whitespace or
	// `=:,` means the token is something else.
	if !strings.ContainsAny(text, " \t=:,") {
		return true
	}
	return false
}

// stripPathPrefix reduces `/usr/bin/ls` and `./ls` to `ls`.
func stripPathPrefix(program string) string {
	if i := strings.LastIndexAny(program, "/\\"); i >= 0 {
		return program[i+1:]
	}
	return program
}

// isAssignment reports whether a field is a VAR=value assignment.
func isAssignment(f field) bool {
	if f.quoted || f.expands {
		return false
	}
	i := strings.Index(f.text, "=")
	if i <= 0 {
		return false
	}
	for _, r := range f.text[:i] {
		if !(r == '_' || (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9')) {
			return false
		}
	}
	return true
}

// --- scanning helpers ---

// indexRune finds c at or after start, or -1.
func indexRune(runes []rune, start int, c rune) int {
	for i := start; i < len(runes); i++ {
		if runes[i] == c {
			return i
		}
	}
	return -1
}

// indexUnescaped finds c at or after start, skipping backslash-escaped
// occurrences, or -1.
func indexUnescaped(runes []rune, start int, c rune) int {
	for i := start; i < len(runes); i++ {
		if runes[i] == '\\' {
			i++
			continue
		}
		if runes[i] == c {
			return i
		}
	}
	return -1
}

// matchParen returns the index of the `)` closing the `(` at open, handling
// nesting, or -1.
func matchParen(runes []rune, open int) int {
	depth := 0
	for i := open; i < len(runes); i++ {
		switch runes[i] {
		case '\\':
			i++
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

// containsExpansion reports whether double-quoted content has an expansion.
func containsExpansion(inner []rune) bool {
	for i := 0; i < len(inner); i++ {
		switch inner[i] {
		case '\\':
			i++
		case '`':
			return true
		case '$':
			// An escaped `\$` was skipped above.
			if i+1 < len(inner) {
				return true
			}
		}
	}
	return false
}

// unescapeDouble resolves backslash escapes inside double quotes.
func unescapeDouble(inner []rune) string {
	var b strings.Builder
	for i := 0; i < len(inner); i++ {
		if inner[i] == '\\' && i+1 < len(inner) {
			switch inner[i+1] {
			case '"', '\\', '$', '`':
				i++
				b.WriteRune(inner[i])
				continue
			case '\n':
				// Line continuation: removed entirely, as unquoted.
				i++
				continue
			}
		}
		b.WriteRune(inner[i])
	}
	return b.String()
}

// scanVarRef reads the variable reference starting at i. It returns the text as
// written and the index of its last rune, or "" if there is no valid reference.
func scanVarRef(runes []rune, i int) (string, int) {
	if i+1 >= len(runes) {
		return "", i
	}
	if runes[i+1] == '{' {
		depth := 0
		for j := i + 1; j < len(runes); j++ {
			switch runes[j] {
			case '{':
				depth++
			case '}':
				depth--
				if depth == 0 {
					return string(runes[i : j+1]), j
				}
			}
		}
		// Unterminated `${`.
		return "", i
	}

	j := i + 1
	// Special parameters such as $? and $@.
	if isSpecialParam(runes[j]) {
		return string(runes[i : j+1]), j
	}
	for j < len(runes) && isNameRune(runes[j]) {
		j++
	}
	if j == i+1 {
		return "", i
	}
	return string(runes[i:j]), j - 1
}

func isNameRune(r rune) bool {
	return r == '_' || (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9')
}

func isSpecialParam(r rune) bool {
	switch r {
	case '?', '$', '!', '@', '*', '#', '-', '0':
		return true
	}
	return false
}
