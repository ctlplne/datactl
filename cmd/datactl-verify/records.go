package main

import (
	"bytes"
	"encoding/json"
	"time"
)

// subject is a kind of record that audit events are about. A line removed from
// its file would otherwise go unnoticed, because only the audit records are
// chained.
type subject struct {
	file string
	what string
	code string // of the findings
	ids  map[string]bool
	skip bool // the file is cut, failed or not in the bundle, and the manifest says so
}

func newSubjects() map[string]*subject {
	return map[string]*subject{
		"change":          {file: "changes.jsonl", what: "change", code: "change", ids: map[string]bool{}},
		"case":            {file: "cases.jsonl", what: "case", code: "case", ids: map[string]bool{}, skip: true},
		"access_approval": {file: "approvals.jsonl", what: "approval", code: "approval", ids: map[string]bool{}, skip: true},
	}
}

// checkEvent makes sure that the record an event is about is in the bundle.
func (v *verifier) checkEvent(n int64, typ, id, at string) {
	s := v.subjects[typ]
	if s == nil || s.skip || s.ids[id] {
		return
	}
	if kind, _ := v.man.Scope["kind"].(string); kind == "range" {
		to, _ := v.man.Scope["to"].(string)
		tt, err1 := time.Parse(time.RFC3339Nano, to)
		et, err2 := time.Parse(time.RFC3339Nano, at)
		if err1 != nil || err2 != nil || !et.Before(tt) {
			return // the run goes past the range to reach a checkpoint
		}
	}
	v.fail(s.code+".missing", s.file, "The audit record on line %d is about the %s %s, which is not in %s. A record was removed from the file.", n, s.what, printable(id), s.file)
}

// declared reports whether the manifest says that a section is cut or failed.
func (v *verifier) declared(section string) bool {
	for _, g := range v.man.Gaps {
		if g["code"] == section+".truncated" || g["code"] == "section.failed" && g["section"] == section {
			return true
		}
	}
	return false
}

// listed returns the lines of a file that the server may leave out, when the
// manifest lists it with a schema that this program knows.
func (v *verifier) records(file, schema, code string, ids map[string]bool, each func(id string, line []byte)) (present bool) {
	for _, mf := range v.man.Files {
		present = present || mf.Name == file && mf.Schema == schema && v.entries[file] != nil
	}
	if !present {
		return false
	}
	var last string
	v.eachLine(file, func(n int64, line []byte) bool {
		canon, err := canonicalize(line)
		var head struct {
			Schema string `json:"schema"`
			ID     string `json:"id"`
		}
		if err != nil || !bytes.Equal(canon, line) || json.Unmarshal(line, &head) != nil || head.Schema != schema || head.ID == "" {
			v.fail(code+".invalid", file, "Line %d is not a record of the schema %s in canonical form.", n, schema)
			return true
		}
		switch {
		case head.ID == last:
			v.fail(code+".duplicate", file, "The record %s appears twice.", printable(head.ID))
		case head.ID < last:
			v.fail(code+".invalid", file, "Line %d is out of order.", n)
		}
		last = head.ID
		if ids != nil {
			ids[head.ID] = true
		}
		each(printable(head.ID), line)
		return true
	})
	return true
}

func (v *verifier) checkCases() {
	s := v.subjects["case"]
	present := v.records(s.file, schemaCase, s.code, s.ids, func(id string, line []byte) {
		var c struct {
			State     string `json:"state"`
			ClosedAt  string `json:"closed_at"`
			Omitted   int    `json:"events_omitted"`
			Exception *struct {
				AskedBy    string `json:"asked_by"`
				ApprovedBy string `json:"approved_by"`
			} `json:"exception"`
			Events []struct {
				At    string `json:"at"`
				Event string `json:"event"`
			} `json:"events"`
		}
		if err := json.Unmarshal(line, &c); err != nil {
			v.fail("case.invalid", s.file, "The record %s cannot be read as a case.", id)
			return
		}
		if closed := c.State == "verified" || c.State == "closed"; closed != (c.ClosedAt != "") {
			v.fail("case.invalid", s.file, "The case %s is %s, which does not fit its closing time.", id, printable(c.State))
		}
		if x := c.Exception; x != nil && x.ApprovedBy != "" && x.ApprovedBy == x.AskedBy {
			v.fail("case.exception", s.file, "One person asked for the exception of %s and approved it.", id)
		} else if c.State == "accepted" && (x == nil || x.ApprovedBy == "") {
			v.fail("case.exception", s.file, "The case %s is accepted, but nobody approved an exception.", id)
		}
		proven := c.Omitted > 0
		var last string
		for _, e := range c.Events {
			if e.At < last {
				v.fail("case.invalid", s.file, "The history of %s is not in the order of time.", id)
				break
			}
			last = e.At
			proven = proven || e.Event == "verified"
		}
		if c.State == "verified" && !proven {
			v.fail("case.unproven", s.file, "The case %s is verified, but its history has no look that showed the problem gone.", id)
		}
	})
	s.skip = !present || v.declared("cases")
}

func (v *verifier) checkApprovals() {
	s := v.subjects["access_approval"]
	present := v.records(s.file, schemaApproval, s.code, s.ids, func(id string, line []byte) {
		var a struct {
			State     string `json:"state"`
			AskedBy   string `json:"asked_by"`
			DecidedBy string `json:"decided_by"`
		}
		if err := json.Unmarshal(line, &a); err != nil {
			v.fail("approval.invalid", s.file, "The record %s cannot be read as an approval.", id)
			return
		}
		if a.DecidedBy != "" && a.DecidedBy == a.AskedBy {
			v.fail("approval.same_person", s.file, "One person asked for the access %s and decided about it.", id)
		}
		if (a.State == "approved" || a.State == "refused") && a.DecidedBy == "" {
			v.fail("approval.invalid", s.file, "The access %s is %s, but the record does not say by whom.", id, a.State)
		}
	})
	s.skip = !present || v.declared("approvals")
}

func (v *verifier) checkOwnership() {
	v.records("ownership.jsonl", schemaOwnership, "ownership", nil, func(id string, line []byte) {
		var w struct {
			Status     string `json:"status"`
			AnsweredAt string `json:"answered_at"`
		}
		if err := json.Unmarshal(line, &w); err != nil {
			v.fail("ownership.invalid", "ownership.jsonl", "The record %s cannot be read.", id)
			return
		}
		if (w.Status == "accepted" || w.Status == "declined") && w.AnsweredAt == "" {
			v.fail("ownership.invalid", "ownership.jsonl", "The responsibility %s is %s, but the record does not say when the person answered.", id, w.Status)
		}
	})
}
