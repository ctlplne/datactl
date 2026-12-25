package connector

// Leaver tells how to take away at a source what was set up there for datactl.
// Every connector implements it, so that somebody who stops using datactl does
// not have to remember which accounts and helpers exist.
type Leaver interface {
	// Leaving lists the steps in the order in which they work. It uses the
	// settings and the account that the last check saw, and never connects:
	// datactl may no longer have access. It never proposes to remove something
	// that datactl did not ask for.
	Leaving(cfg Config, identity string) []LeavingStep
}

// LeavingStep is one thing to take away.
type LeavingStep struct {
	Title  string `json:"title"`
	Where  string `json:"where,omitempty" doc:"Where to do it, and as whom"`
	Script string `json:"script,omitempty" doc:"Statements or commands for an administrator of the source to read and run. datactl does not run them."`
	Note   string `json:"note,omitempty"`
}
