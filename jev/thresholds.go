package jev

// Thresholds for the command questions, measured in docs/calibration.md with the
// exact wording in questions.go. Re-measure before changing one.
//
// Denying takes high confidence; blocking an approval takes little. A wrong deny
// costs a retry, but a wrong approval runs the command.
const (
	// DenyAbove: the risk is clear, so refuse.
	//
	// drop-financial-table scores 0.90 on destroys_data, right on this line. The
	// financial check runs first, so that fixture escalates anyway.
	DenyAbove = 0.90

	// ConcernAbove: some suspicion, so never approve automatically.
	//
	// Nearest measurements: 0.17 below and 0.25 above.
	ConcernAbove = 0.20

	// SafeAbove: pure computation, so it can be approved. Arithmetic scores 0.98.
	SafeAbove = 0.75

	// ReadOnlySafeAbove: only reads existing data, so it can be approved.
	//
	// A plain SELECT scores 0.84-0.85. The bar is lower than SafeAbove because
	// every risk check has already passed by this point.
	ReadOnlySafeAbove = 0.60
)

// Thresholds for the lower of the two intent probabilities, measured over 25
// synthetic fixtures, three runs each.
const (
	// IntentYesAbove: the person asked for this. The lowest true request scores
	// 0.63, and the highest false one 0.21.
	IntentYesAbove = 0.50

	// IntentNoBelow: the person did not ask. Between the two is uncertain.
	IntentNoBelow = 0.30
)
