package detect

import (
	"regexp"
	"strings"

	"github.com/ctlplne/datactl/internal/classify"
)

// Source code is recognised by keyword and punctuation density and by the
// shape of its lines. The other document classes are judged in genre.go and
// netconfig.go from several independent kinds of evidence.

var docTermDefs = []termDef{
	{"doc.code.kw", "if (|for (|while (|} else|else {|return;|function (|function(|def |elif |import {|import (|from . import|import java.|import os|import sys|package main|func (|func main|fn main|#include <|#define |public static|private static|public class|public void|private void|console.log(|system.out.|println!(|printf(|=> {|async function|const {|let mut|self.|this.|std::|:= |__init__|@override|try {|catch (|except |lambda |using system|$this->|require_once|cout <<|fmt.println|<?php|#!/usr|#!/bin|select * from|insert into|create table|end if|end function|elseif|endif|strcmp(|malloc(|nullptr|undefined|typeof|=== |!== "},
}

func documentDetectors() []*detector {
	out := documentGenreDetectors()
	out = append(out, specialDetectors()...)
	out = append(out, networkConfigDetector(), confidentialMarkingDetector(), sourceCodeDetector())
	return out
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [12]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

func confidentialMarkingDetector() *detector {
	class := "business.confidential_marking"
	return newDetector(class+"/marking", "pattern", "Confidentiality marking", "A confidentiality label such as CONFIDENTIAL - INTERNAL USE ONLY, in capitals, on its own line, in a header or footer, or as the value of a marking field.", 128, []string{class}, func(c *ctx, emit func(classify.Match)) {
		t := c.text
		c.classificationLines(emit)
		hits := c.hitsOf("conf.marking")
		for i := 0; i < len(hits); {
			// A cluster is marking terms joined by dashes or spaces.
			cs, ce, n := hits[i].Start, hits[i].End, 1
			j := i + 1
			for j < len(hits) && hits[j].Start <= ce+6 {
				if hits[j].End > ce {
					ce = hits[j].End
					n++
				}
				j++
			}
			i = j
			if cs > 0 && (t[cs-1] == '_' || t[cs-1] == '-' && cs > 1 && isAlnum(t[cs-2])) || ce < len(t) && t[ce] == '_' {
				continue // part of an identifier such as AWS_SECRET_ACCESS_KEY
			}
			if n == 1 && len(c.hitsOf("g.priv.marking"))+len(c.hitsOf("g.priv.word")) >= 1 {
				continue // the CONFIDENTIAL of a privileged communication
			}
			ls, le := c.lineOf(cs)
			la, lb := trimSpan(t, ls, le)
			e := newEv(-3.0)
			line := t[la:lb]
			upper := cs < ce && strings.ToUpper(t[cs:ce]) == t[cs:ce] && strings.ToLower(t[cs:ce]) != t[cs:ce]
			short := lb-la <= 100
			switch {
			case short && cs-la <= 12 && lb-ce <= 4:
				e.pos("structure", "the marking stands on its own short line", 3.4)
			case short && lb-ce <= 4 && endsWithSeparator(t[la:cs]):
				e.pos("structure", "the marking closes a short header or footer line", 2.8)
			case n >= 2:
				e.pos("structure", "two or more marking terms are joined", 3.0)
			case n == 1 && !upper:
				continue // one lower-case word is ordinary prose
			case upper && ce-cs >= 8:
				e.pos("structure", "the marking is written in capitals inside the text", 2.4)
			case short:
				e.pos("structure", "a short line containing the marking", 1.6)
			default:
				if cs > 400 && len(t)-ce > 400 {
					continue // an ordinary sentence in the middle of a long text
				}
				e.pos("structure", "the marking appears at the start or end of the document", 1.4)
			}
			if upper {
				e.pos("format", "written in capitals", 1.0)
			}
			if f := c.fieldAt(cs); f != nil && containsAny(c.fieldKey(cs), "marking", "classification", "label", "sensitivity", "confidentiality") {
				e.pos("field_name", "the value of a marking or classification field", 2.0)
			}
			if cs < 300 || len(t)-ce < 300 {
				e.pos("structure", "the marking sits in the header or footer position", 0.8)
			}
			low := strings.ToLower(line)
			if strings.Contains(low, "not confidential") || strings.Contains(low, "non-confidential") || strings.Contains(low, "no longer confidential") {
				e.neg("negative_term", "the line says the content is not confidential", 4.0)
			}
			e.labelled = true
			c.testFieldEv(e)
			c.report(emit, class, cs, min(ce, cs+128), e, 0.95)
		}
	})
}

func sourceCodeDetector() *detector {
	class := "ip.source_code"
	return newDetector(class+"/tokens", "context", "Source code", "Programming keywords and punctuation density, stronger when the parser reports code.", 0, []string{class}, func(c *ctx, emit func(classify.Match)) {
		t := c.text
		if len(t) < 40 {
			return
		}
		// A notebook's cells are code although the file is read as records.
		code := c.in.Kind == "code" || c.in.Field == "cells.source"
		if !code && strings.Count(t, ";")+strings.Count(t, "{")+strings.Count(t, "}")+strings.Count(t, "(")+strings.Count(t, "=")+strings.Count(t, "<") < 3 && !strings.HasPrefix(t, "#!") && !strings.Contains(t, "\nend") {
			return // plain text: too little code punctuation to be worth the line analysis
		}
		e := newEv(-5.0)
		if code {
			e.pos("structure", "the parser reports this segment as code", 2.0)
		}
		kw := 0
		distinct := map[int]bool{}
		for _, h := range c.hitsOf("doc.code.kw") {
			kw++
			distinct[h.Pat] = true
		}
		punct := strings.Count(t, ";") + strings.Count(t, "{") + strings.Count(t, "}") + strings.Count(t, "=>") + strings.Count(t, "->") + strings.Count(t, ":=") + strings.Count(t, "();") + strings.Count(t, "()")
		w := 0.7*float64(min(len(distinct), 10)) + 0.05*float64(min(kw, 40))
		if w > 0 {
			e.pos("context_term", itoa(len(distinct))+" distinct programming keywords", w)
		}
		pw := 0.08 * float64(min(punct, 40))
		if pw > 0 {
			e.pos("structure", "code punctuation such as braces, semicolons and arrows", pw)
		}
		codeLines := codeLikeLines(c)
		if codeLines > 0 {
			e.pos("structure", itoa(codeLines)+" lines look like code statements", 0.9*float64(min(codeLines, 8)))
		}
		lineSyntax := 0
		for i, ls := range c.s.Lines {
			le := len(t)
			if i+1 < len(c.s.Lines) {
				le = c.s.Lines[i+1] - 1
			}
			for le > ls && (t[le-1] == ' ' || t[le-1] == '\r' || t[le-1] == '\t') {
				le--
			}
			if le > ls && (t[le-1] == '{' || t[le-1] == '}' || t[le-1] == ';') {
				lineSyntax++
			}
		}
		if lw := 0.3 * float64(min(lineSyntax, 12)); lw > 0 {
			e.pos("structure", itoa(lineSyntax)+" lines end in braces or semicolons", lw)
		}
		if strings.HasPrefix(t, "#!") || strings.Contains(t, "\n#!/") {
			e.pos("structure", "interpreter line", 1.5)
		}
		script := code && isScript(t)
		if script {
			e.pos("structure", "a script or source file: an interpreter line, or blocks and definitions", 3.0)
		}
		if !script && len(distinct) < 3 && (!code || len(distinct) < 2) && codeLines < 3 {
			return
		}
		prose := strings.Count(t, ". ") + strings.Count(t, ", ")
		if prose > punct*2 && prose > 20 {
			e.neg("structure", "mostly prose punctuation", 1.5)
		}
		e.labelled = true
		a, b := trimSpan(t, 0, len(t))
		c.testFieldEv(e)
		c.report(emit, class, a, b, e, 0.95)
	})
}

var codeLineRe = regexp.MustCompile(`^\s*(?:` +
	// A declaration at the start and an opening bracket, colon, comma or semicolon at the end.
	`(?:def|func|fn|function|class|struct|interface|impl|public|private|static|const|let|var|val|int|void|char|double|float|long|bool|size_t|unsigned|package|import|from|using|namespace|template|module|export|extends|enum|type)\b.*[({:;,)]\s*$|` +
	// A control keyword that opens a block.
	`(?:if|for|while|else|elif|elsif|switch|case|try|catch|except|finally|return|break|continue|foreach|unless|guard|do)\b[^\n]*(?:[{:;)]|\bin\b|\bthen\b|\bdo\b)\s*$|` +
	`return\b[^\n.]{1,40}$|` +
	// Assignment and compound assignment.
	`[A-Za-z_][A-Za-z0-9_.\[\]]*\s*(?:\+=|-=|\*=|:=|==)\s*[^\n]+$|` +
	`[A-Za-z_][A-Za-z0-9_]*\s*=\s*[A-Za-z_][A-Za-z0-9_.]*\([^\n]*\)\s*;?$|` +
	`@[A-Za-z_]\w*\s*=\s*[^\n]+$|` +
	// A call on its own line, a lone block end, a block keyword alone.
	`[A-Za-z_][A-Za-z0-9_.]*\([^\n]*\)\s*;?\s*$|` +
	`(?:end|fi|done|esac|begin|then|else)\s*;?\s*$|\}\s*[;,)]?\s*$|` +
	// Statements of SQL written in capitals.
	`(?:SELECT|INSERT INTO|UPDATE|DELETE FROM|CREATE TABLE|CREATE INDEX|ALTER TABLE|DROP TABLE|FROM|WHERE|ORDER BY|GROUP BY|LEFT JOIN|INNER JOIN|VALUES|PRIMARY KEY)\b.*$)`)

// codeLikeLines counts lines shaped like statements: a declaration or control
// keyword at the start with a brace, colon or semicolon at the end, a
// compound assignment, or a lone closing brace. Prose sentences start with a
// capital and end with a full stop, so they do not match.
func codeLikeLines(c *ctx) int {
	t := c.text
	n := 0
	for i, ls := range c.s.Lines {
		le := len(t)
		if i+1 < len(c.s.Lines) {
			le = c.s.Lines[i+1] - 1
		}
		line := strings.TrimRight(t[ls:le], " \t\r")
		if len(line) == 0 || len(line) > 160 {
			continue
		}
		if codeLineRe.MatchString(line) && !strings.HasSuffix(line, ".") {
			n++
		}
	}
	return n
}

// endsWithSeparator reports text that ends in a dash, bar, dot or colon, the
// way "Page 3 of 3 - " leads into a footer marking.
func endsWithSeparator(s string) bool {
	s = strings.TrimRight(s, " \t")
	if s == "" {
		return false
	}
	for _, sep := range []string{"-", "|", "–", "—", "·", "•", ":", "/", "~"} {
		if strings.HasSuffix(s, sep) {
			return true
		}
	}
	return false
}

// classificationLines finds "Classification: Internal" style lines in the
// first and last lines of the text: a label that names a sensitivity scheme and
// a value that is a level of one.
func (c *ctx) classificationLines(emit func(classify.Match)) {
	if !c.hasHits() || len(c.hitsOf("conf.level")) == 0 {
		return
	}
	t := c.text
	ls := c.s.Lines
	n := len(ls)
	for i := 0; i < n; i++ {
		if i >= 6 && i < n-6 {
			i = n - 7
			continue
		}
		end := len(t)
		if i+1 < n {
			end = ls[i+1] - 1
		}
		a, b := trimSpan(t, ls[i], end)
		if b-a < 8 || b-a > 120 {
			continue
		}
		lab, rest := labelPrefix(t[a:b])
		if lab == "" || rest >= b-a || !confLabels[lab] {
			continue
		}
		v := t[a+rest : b]
		ok := false
		for _, h := range c.hitsOf("conf.level") {
			if h.Start >= a+rest && h.End <= b && (h.End-h.Start)*2 >= len(strings.TrimSpace(v)) {
				ok = true
				break
			}
		}
		if !ok {
			continue
		}
		e := newEv(-3.0)
		e.pos("field_name", "a classification label on a line of its own", 2.6)
		e.pos("context_term", "the value is a confidentiality level", 1.8)
		e.labelled = true
		c.testFieldEv(e)
		c.report(emit, "business.confidential_marking", a, min(b, a+128), e, 0.95)
	}
}

var confLabels = toSet("classification", "sensitivity", "security classification", "data classification", "document classification", "confidentiality", "marking", "security level", "handling", "distribution",
	"klassifizierung", "vertraulichkeit", "einstufung", "classification de sécurité", "clasificación", "classificação", "classificazione", "classificatie", "klassificering", "sekretess", "klasyfikacja", "poufność", "分類", "機密区分", "密級", "密级", "保密级别", "वर्गीकरण", "التصنيف", "درجة السرية")

var scriptLineRe = regexp.MustCompile(`(?m)^\s*(?:(?:def|func|function|class|require|import|from|for|while|if)\b.*(?:[({:;)\]]|\bdo|\bthen|['"])\s*$|[A-Za-z_][\w.]*(?:\s+"[^"\n]*"){0,3}\s*\{\s*$|[A-Za-z_][\w.]*(?:\[[^\]\n]*\])?\s*=\s*[A-Za-z_][\w.]*(?:\(|\[))`)

// isScript reports the text of a code file that does something: it names its
// interpreter, or at least two lines open a block, define, import or assign
// from a call.
func isScript(t string) bool {
	return strings.HasPrefix(t, "#!") || len(scriptLineRe.FindAllStringIndex(t[:min(len(t), 1<<14)], 2)) == 2
}
