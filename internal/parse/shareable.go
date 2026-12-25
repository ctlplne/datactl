package parse

// SharedProcessSafe reports whether a document may be read by a parser process
// that reads other documents too: plain text, delimited text and JSON. They are
// read in one pass by code of this module and the standard library that keeps
// nothing when it returns. Archives, Office files, PDF, mail, markup and every
// binary format get a process of their own, and so does whatever only might be
// one of these. head is the beginning of the document, at least HeadSize bytes
// or all of it.
func SharedProcessSafe(head []byte, name string) bool {
	switch detect(head[:min(len(head), HeadSize)], safeName(name)).f {
	case fmtText, fmtMarkdown, fmtCSV, fmtJSON, fmtNDJSON:
		return true
	}
	return false
}

// HeadSize is how much of a document the detection of its format looks at.
const HeadSize = headSize
