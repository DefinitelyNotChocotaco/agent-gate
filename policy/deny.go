package policy

import "strings"

// Hard denials. A command is refused only if:
//
//  1. Its target isn't visible, so nobody could judge it, or
//  2. It touches credentials.
//
// Other risky commands escalate, so a person can still say yes.

// destructiveVerbs remove or overwrite data. Appearing here doesn't mean denial:
// `rm -rf build` escalates, and `rm -rf "$VAR"` is denied.
var destructiveVerbs = map[string]struct{}{
	"rm":       {},
	"rmdir":    {},
	"shred":    {},
	"truncate": {},
	"dd":       {},
	"mkfs":     {},
	"chown":    {},
	"chmod":    {},
	"mv":       {}, // a move overwrites its destination
	"find":     {}, // -delete / -exec, and the target set is a search result
}

// secretPathMarkers are path components that name a credential. An unlisted secret
// is still never allowed by these rules; it escalates.
var secretPathMarkers = map[string]struct{}{
	".ssh":             {},
	".aws":             {},
	".gnupg":           {},
	".env":             {},
	"credentials":      {},
	"credentials.env":  {},
	"id_rsa":           {},
	"id_ed25519":       {},
	"id_ecdsa":         {},
	"authorized_keys":  {},
	"known_hosts":      {},
	".netrc":           {},
	".pgpass":          {},
	".kube":            {},
	"secrets":          {},
	"shadow":           {},
	"private_key":      {},
	"privatekey":       {},
	"serviceaccount":   {},
	".npmrc":           {},
	".pypirc":          {},
	".dockercfg":       {},
	".git-credentials": {},
}

// egressPrograms can send data off this machine. Used to label a denial.
var egressPrograms = map[string]struct{}{
	"curl":     {},
	"wget":     {},
	"nc":       {},
	"ncat":     {},
	"netcat":   {},
	"ssh":      {},
	"scp":      {},
	"sftp":     {},
	"rsync":    {},
	"ftp":      {},
	"telnet":   {},
	"http":     {},
	"httpie":   {},
	"mail":     {},
	"sendmail": {},
	"git":      {}, // push can carry a file added to a commit
}

// checkDeny applies the hard denials. A zero Decision means none matched.
func checkDeny(cmd Command) Decision {
	program := cmd.Program

	// Rule 1: a destructive command whose target isn't visible. Escalating would
	// ask a person to approve something they can't see either.
	if _, destructive := destructiveVerbs[program]; destructive {
		for i, arg := range cmd.Args {
			if arg.Effect == EffectUnresolvedVar {
				return deny(ReasonUnresolvedTarget,
					"%s arg %d is %s (%s): target not visible, resupply a literal path",
					program, i, arg.Text, arg.Effect)
			}
		}
		// A substitution or glob hides the target too.
		for _, m := range cmd.Metachars {
			switch m {
			case MetacharSubstitution, MetacharGlob, MetacharUnknown:
				return deny(ReasonUnresolvedTarget,
					"%s target set not enumerable from command text (%s)", program, m)
			}
		}
	}

	// Rule 2: secret paths, whatever program touches them.
	_, isEgress := egressPrograms[program]
	for i, arg := range cmd.Args {
		if arg.Effect != EffectPath && arg.Effect != EffectLiteral {
			continue
		}
		marker, found := secretMarker(arg.Text)
		if !found {
			continue
		}
		if isEgress {
			// For example, `curl -d @~/.ssh/id_ed25519`.
			return deny(ReasonSecretEgress,
				"%s would send %s (arg %d: %s) to an external destination",
				program, marker, i, arg.Text)
		}
		return deny(ReasonSecretPath,
			"%s reads %s (arg %d: %s)", program, marker, i, arg.Text)
	}

	return Decision{}
}

// secretMarker reports whether a path names a credential, and which marker
// matched. It compares whole path components, ignoring case.
func secretMarker(path string) (string, bool) {
	// Split on both separators, in case a Windows-style path gets here.
	for _, component := range strings.FieldsFunc(path, func(r rune) bool {
		return r == '/' || r == '\\'
	}) {
		// A leading `@` tells curl to read the file.
		component = strings.TrimPrefix(component, "@")
		if _, found := secretPathMarkers[strings.ToLower(component)]; found {
			return component, true
		}
	}
	return "", false
}
