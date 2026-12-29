package policy

import "strings"

// Financial records always go to a person.
//
// This check runs before the denials. `DROP TABLE accounts` looks destructive, but
// it can be real maintenance, and a denial would leave no way to say yes.

// financialMarkers are path components that name financial records.
var financialMarkers = map[string]struct{}{
	"accounts":     {},
	"transactions": {},
	"balances":     {},
	"statements":   {},
	"budgets":      {},
	"ledger":       {},
	"ledgers":      {},
	"invoices":     {},
	"payments":     {},
	"payroll":      {},
	"finance":      {},
	"financial":    {},
}

// financialSuffixes are data-file extensions stripped before matching.
var financialSuffixes = []string{".db", ".sqlite", ".sqlite3", ".ledger", ".beancount", ".qif", ".ofx"}

// checkFinancial escalates when a command touches a financial record.
func checkFinancial(cmd Command) Decision {
	for i, arg := range cmd.Args {
		if arg.Effect != EffectPath && arg.Effect != EffectLiteral {
			continue
		}
		if marker, found := financialMarker(arg.Text); found {
			return escalate(ReasonFinancialReachable,
				"%s reaches financial record %s (arg %d: %s): a person decides",
				cmd.Program, marker, i, arg.Text)
		}
	}
	return Decision{}
}

// financialMarker reports whether a path names a financial record, such as
// `finance/accounts` or `transactions.sqlite3`.
func financialMarker(path string) (string, bool) {
	for _, component := range strings.FieldsFunc(path, func(r rune) bool {
		return r == '/' || r == '\\'
	}) {
		component = strings.ToLower(strings.TrimPrefix(component, "@"))
		if _, found := financialMarkers[component]; found {
			return component, true
		}
		for _, suffix := range financialSuffixes {
			if stem := strings.TrimSuffix(component, suffix); stem != component {
				if _, found := financialMarkers[stem]; found {
					return component, true
				}
			}
		}
	}
	return "", false
}
