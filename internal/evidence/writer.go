package evidence

import "github.com/ctlplne/datactl/internal/archive"

// Records writes the lines of a JSON Lines file. A section gets one from
// Contribution.File.
type Records struct {
	e     *archive.Entry
	limit int
}

// Add writes one record in canonical form. It returns ErrLimit when the record
// does not fit; the section then stops and declares the cut as a gap.
func (r *Records) Add(v any) error {
	if r.full() {
		return ErrLimit
	}
	return r.e.Add(v)
}

func (r *Records) addLine(line []byte) error {
	if r.full() {
		return ErrLimit
	}
	return r.e.Line(line)
}

func (r *Records) full() bool { return r.limit > 0 && r.e.Records() >= int64(r.limit) }

// Count is the number of records written so far.
func (r *Records) Count() int64 { return r.e.Records() }
