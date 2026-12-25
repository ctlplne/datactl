// Package detect holds the built-in detectors.
//
// Each detector reads the shared index of the input (classify.Input.Scan) and
// the per-input analysis in ctx, proposes matches and explains them with
// signals for and against. Detectors are deterministic, keep no state between
// calls and never put a matched value in a signal.
package detect
