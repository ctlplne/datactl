package detect

import (
	"regexp"
	"strings"

	"github.com/ctlplne/datactl/internal/classify"
)

// An employee number often stands in parentheses right after the person it
// belongs to: "Anna Baker (E-543691)", "From J. Smith (EMP398798) to ...".
// The shape is a short upper-case prefix and five to eight digits.

var parenCodeRe = regexp.MustCompile(`^\(\s*([A-Z]{1,4}-?[0-9]{5,8})\s*\)`)

var wholeCodeRe = regexp.MustCompile(`^[A-Z]{1,5}-?[0-9]{5,8}$`)

var employeePrefixes = toSet("E", "EMP", "EE", "PN", "MA", "MIT", "STF", "STAFF", "WRK", "HR", "EID", "PER", "P")

func employeeCodeDetector() *detector {
	class := "employment.employee_id"
	return newDetector(class+"/after-name", "structure", "Employee number after a name", "A short upper-case prefix and five to eight digits in parentheses right after a person's name.", 20, []string{class}, func(c *ctx, emit func(classify.Match)) {
		t := c.text
		if len(t) < 6 {
			return
		}
		if (c.in.Kind == "cell" || c.in.Kind == "field") && len(t) <= 16 && t[0] >= 'A' && t[0] <= 'Z' {
			// A cell that is nothing but a prefixed number: E-539587, EMP822327.
			if a, b := c.trimmed(); b-a >= 6 && b-a <= 12 && wholeCodeRe.MatchString(t[a:b]) {
				pre := strings.TrimRight(t[a:b][:strings.IndexAny(t[a:b], "0123456789")], "-")
				if employeePrefixes[pre] && pre != "P" {
					e := newEv(-3.0)
					e.pos("format", "an employee-number prefix ("+pre+") and digits fill the cell", 3.0)
					e.labelled = true
					c.fieldEvInfo(e, class, false, c.field)
					c.testFieldEv(e)
					c.report(emit, class, a, b, e, 0.85)
					return
				}
			}
		}
		if len(t) < 12 || !strings.Contains(t, "(") {
			return
		}
		for i := 3; i < len(t); i++ {
			if t[i] != '(' {
				continue
			}
			m := parenCodeRe.FindStringSubmatchIndex(t[i:min(len(t), i+24)])
			if m == nil {
				continue
			}
			a, b := i+m[2], i+m[3]
			code := t[a:b]
			prefix := strings.TrimRight(strings.TrimRight(code[:strings.IndexAny(code, "0123456789")], "-"), "-")
			// The word before the parenthesis is the end of a name.
			ws, we := wordBack(t, i)
			if ws < 0 || i-we > 1 || !isCapWord(t, ws, we) && isASCII(t[ws:we]) {
				continue
			}
			e := newEv(-3.2)
			e.pos("structure", "a code in parentheses right after a name", 2.2)
			if employeePrefixes[prefix] {
				e.pos("format", "an employee-number prefix ("+prefix+") and digits", 1.4)
			}
			if c.near(ctxSet(class), a, b) {
				e.pos("context_term", "an employee label nearby", 1.0)
			}
			e.labelled = true
			c.testFieldEv(e)
			c.report(emit, class, a, b, e, 0.9)
		}
	})
}
