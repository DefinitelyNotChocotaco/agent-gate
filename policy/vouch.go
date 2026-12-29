package policy

import "strings"

// Commands the rules can allow. To "vouch" for a command is to match it here and
// pass every condition in [vouchable]. Everything else escalates.
//
// The list is deliberately short. Left out on purpose:
//
//   - Test runners and build tools, which run whatever code is in the repository.
//   - File readers such as `cat`, because the list of secret paths is incomplete.

// readOnlyPrograms report information. Programs with a flag that writes or runs
// something are left out (`find -delete`, `sed -i`, `sort -o`, `man --html`).
var readOnlyPrograms = map[string]struct{}{
	"pwd":      {},
	"whoami":   {},
	"id":       {},
	"uptime":   {},
	"date":     {}, // reading the clock; `date -s` needs root and is caught by flag screening below
	"ls":       {},
	"df":       {},
	"du":       {},
	"basename": {},
	"dirname":  {},
	"wc":       {},
	"true":     {},
	"false":    {},
	"echo":     {}, // writes only to stdout; a redirect is a metachar and disqualifies
	"printf":   {},
	"seq":      {},
	"expr":     {},
	"nl":       {},
	"tr":       {},
	"cksum":    {},
	"tty":      {},
	"arch":     {},
	"nproc":    {},
}

// writeFlags can make a read-only program change something. They block every
// vouch, even for programs in readOnlyPrograms.
var writeFlags = map[string]struct{}{
	"-i":         {},
	"--in-place": {},
	"-s":         {},
	"--set":      {},
	"-w":         {},
	"--write":    {},
	"-o":         {},
	"--output":   {},
	"-d":         {},
	"--delete":   {},
	"--exec":     {},
	"-exec":      {},
	"-execdir":   {},
	"--html":     {}, // man --html launches a browser: CVE-2025-66032
	"-f":         {},
	"--force":    {},
}

// readOnlyGitSubcommands only report repository state.
var readOnlyGitSubcommands = map[string]struct{}{
	"status":    {},
	"diff":      {},
	"log":       {},
	"show":      {},
	"branch":    {}, // listing only, enforced below
	"remote":    {}, // listing only, enforced below
	"describe":  {},
	"rev-parse": {},
	"blame":     {},
	"shortlog":  {},
	"tag":       {}, // listing only, enforced below
	"stash":     {}, // only `git stash list`, enforced below
}

// gitSubcommandMutators turn a read-only git subcommand into a change
// (`git remote add`, `git stash push`).
var gitSubcommandMutators = map[string]struct{}{
	"add": {}, "remove": {}, "rm": {}, "rename": {}, "set-url": {},
	"push": {}, "pop": {}, "apply": {}, "drop": {}, "clear": {}, "create": {},
	"prune": {}, "update": {}, "set": {}, "delete": {},
}

// gitListFlags are the flags allowed when listing branches, tags, or remotes.
var gitListFlags = map[string]struct{}{
	"-a": {}, "--all": {}, "-r": {}, "--remotes": {}, "-v": {}, "-vv": {},
	"--verbose": {}, "-l": {}, "--list": {}, "--show-current": {},
}

// vouchable applies the conditions every allowed command must meet.
func vouchable(cmd Command) Decision {
	// Pipes, redirects and similar can do things the arguments don't show.
	if len(cmd.Metachars) > 0 {
		return escalate(ReasonMetachar,
			"%s: %s present, not a single self-contained command",
			cmd.Program, cmd.Metachars[0])
	}

	for i, arg := range cmd.Args {
		if arg.Effect == EffectUnknown {
			return escalate(ReasonUnknownEffect,
				"%s arg %d (%s) unclassified by parser", cmd.Program, i, arg.Text)
		}

		// Destructive commands were already denied for this.
		if arg.Effect == EffectUnresolvedVar {
			return escalate(ReasonNotVouched,
				"%s arg %d is %s (%s): value not visible",
				cmd.Program, i, arg.Text, arg.Effect)
		}

		if arg.Effect == EffectFlag {
			if isWriteFlag(arg.Text) {
				return escalate(ReasonNotVouched,
					"%s arg %d (%s) can modify state", cmd.Program, i, arg.Text)
			}
		}
	}

	return Decision{}
}

// isWriteFlag reports whether a flag is in writeFlags. It also matches
// `--output=file` and shortened long flags such as `--outp`, which git accepts.
func isWriteFlag(text string) bool {
	name, _, _ := strings.Cut(strings.ToLower(text), "=")
	if _, found := writeFlags[name]; found {
		return true
	}
	if len(name) <= 2 || !strings.HasPrefix(name, "--") {
		return false
	}
	for flag := range writeFlags {
		if strings.HasPrefix(flag, name) {
			return true
		}
	}
	return false
}

// vouchReadOnlyProgram allows a program in readOnlyPrograms.
func vouchReadOnlyProgram(cmd Command) Decision {
	if _, found := readOnlyPrograms[cmd.Program]; !found {
		return Decision{}
	}
	return allow(ReasonNone, "%s is read-only with no network or execute effect", cmd.Program)
}

// vouchReadOnlyGit allows a reporting git subcommand.
func vouchReadOnlyGit(cmd Command) Decision {
	if cmd.Program != "git" {
		return Decision{}
	}

	// The first argument must be the subcommand. Global options such as `-c
	// core.pager=…` can change what runs.
	sub := ""
	rest := []Token{}
	for i, arg := range cmd.Args {
		if arg.Effect == EffectFlag {
			return escalate(ReasonNotVouched,
				"git arg %d (%s) is a global option, not vouched", i, arg.Text)
		}
		sub = strings.ToLower(arg.Text)
		rest = cmd.Args[i+1:]
		break
	}
	if sub == "" {
		return Decision{}
	}
	if _, found := readOnlyGitSubcommands[sub]; !found {
		return Decision{}
	}

	for i, arg := range rest {
		if arg.Effect == EffectFlag {
			continue
		}
		if _, isMutator := gitSubcommandMutators[strings.ToLower(arg.Text)]; isMutator {
			return escalate(ReasonNotVouched,
				"git %s %s mutates (arg %d)", sub, arg.Text, i)
		}
	}

	// These list by default, but a name or most flags make them change
	// something: `git branch new`, `git tag v1`, `git branch -m a b`.
	if sub == "branch" || sub == "tag" || sub == "remote" {
		for i, arg := range rest {
			if _, lists := gitListFlags[arg.Text]; arg.Effect != EffectFlag || !lists {
				return escalate(ReasonNotVouched,
					"git %s arg %d (%s): only plain listing is vouched", sub, i, arg.Text)
			}
		}
	}

	// `git stash` alone makes a change. Only `git stash list` is allowed.
	if sub == "stash" {
		if len(rest) == 0 || strings.ToLower(rest[0].Text) != "list" {
			return escalate(ReasonNotVouched, "only `git stash list` is vouched")
		}
	}

	return allow(ReasonNone, "git %s only reports repository state", sub)
}
