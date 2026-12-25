package detect

import (
	"regexp"
	"strings"

	"github.com/ctlplne/datactl/internal/classify"
)

// Document-level classes are recognised by weighted term evidence over a whole
// segment. Each group of terms has a weight; the first distinct term in a group
// counts in full, further distinct terms count geometrically less (so that ten
// weak words do not equal one strong marking), and repeats of the same term add
// a little. The sum is added to a low prior, so a document needs several
// independent kinds of evidence to cross the default threshold.

type termGroup struct {
	set    string
	weight float64
	label  string
	maxN   int // distinct terms counted
}

type docSpec struct {
	class, id, title, explain string
	prior                     float64
	groups                    []termGroup
	minBytes                  int
	minGroups                 int // groups that must contribute
}

var docTermDefs = []termDef{
	{"doc.priv.strong", "privileged and confidential|attorney-client|attorney client|attorney work product|work product doctrine|prepared at the direction of counsel|prepared in anticipation of litigation|legal advice|privileged & confidential|subject to attorney-client|solicitor-client|legal professional privilege|anwaltliche schweigepflicht|anwaltsgeheimnis|secret professionnel|privilegio abogado-cliente|segreto professionale|sigilo profissional|advocaat-cliënt|advokatsekretess|tajemnica adwokacka|弁護士秘匿特権|律师"},
	{"doc.priv.weak", "counsel|attorney|lawyer|law firm|litigation|legal opinion|lawsuit|settlement|deposition|subpoena|counsel's advice|outside counsel|general counsel|anwalt|avocat|abogado|avvocato|advogado|advocaat|advokat|adwokat"},
	{"doc.contract.strong", "whereas|hereinafter|witnesseth|governing law|entire agreement|force majeure|in witness whereof|severability|indemnif|non-disclosure|statement of work|master services agreement|notwithstanding the foregoing|hereby agrees|shall be governed by|party of the first part|disclosing party|receiving party|vertragspartei|gerichtsstand|salvatorische klausel|les parties|clause de|partes contratantes|cláusula|parti contraenti|clausola|overeenkomst tussen|avtalsparter|strony umowy|甲方|乙方|契約書"},
	{"doc.contract.weak", "agreement|parties|party|effective date|term and termination|liability|warranty|obligations|licensor|licensee|confidentiality|termination|assignment|jurisdiction|arbitration|counterparts|amendment|breach|vertrag|contrat|contrato|contratto|contrato|overeenkomst|avtal|umowa|契約"},
	{"doc.fin.strong", "unaudited|preliminary results|not yet public|not yet announced|embargo|material non-public|mnpi|earnings release|prior to release|pre-announcement|quarterly results|guidance|full-year forecast|revenue forecast|internal forecast|unreleased|before the announcement|nicht öffentlich|prévisions|pronóstico|previsioni|previsão|prognose|prognoza|業績予想"},
	{"doc.fin.weak", "forecast|projected|revenue|ebitda|earnings|eps|operating income|net income|yoy|outlook|budget|run rate|arr|burn rate|margin|q1|q2|q3|q4|fiscal year|quarter|umsatz|gewinn|chiffre d'affaires|bénéfice|ingresos|beneficio|fatturato|utile|receita|lucro|omzet|winst|intäkter|vinst|przychody|zysk"},
	{"doc.ma.strong", "merger|acquisition|takeover|tender offer|letter of intent|term sheet|due diligence|purchase price|data room|divestiture|spin-off|definitive agreement|share purchase agreement|exclusivity period|project codename|go-shop|übernahme|fusion|rachat|adquisición|fusión|acquisizione|fusione|aquisição|overname|förvärv|przejęcie|買収|合併"},
	{"doc.ma.weak", "target company|synergies|acquirer|bidder|valuation|ebitda multiple|earn-out|escrow|closing date|regulatory approval|antitrust|board approval|shareholders|stake|offer price|premium|financing|advisor|investment bank"},
	{"doc.exp.strong", "itar|ear99|eccn|export controlled|export-controlled|export administration regulations|international traffic in arms|usml|u.s. munitions list|ear controlled|9e515|3a001|5a002|defense article|defence article|ausfuhrgenehmigung|exportkontrolle|contrôle des exportations|control de exportaciones|controllo delle esportazioni|controle de exportação|exportcontrole|exportkontroll|kontrola eksportu|輸出管理|出口管制"},
	{"doc.exp.weak", "dual-use|dual use|technical data|ccl|export license|export licence|foreign person|deemed export|munitions|encryption item|güterliste|biens à double usage"},
	{"doc.res.strong", "unpublished|patent pending|patent application|prior art|trade secret|lab notebook|invention disclosure|manuscript|preprint|proprietary formula|proprietary method|embargoed until|do not publish|forschungsergebnisse|résultats de recherche|resultados de investigación|risultati della ricerca|resultados da pesquisa|onderzoeksresultaten|forskningsresultat|wyniki badań|研究成果"},
	{"doc.res.weak", "abstract|hypothesis|methodology|experiment|findings|claims|invention|prototype|formula|formulation|synthesis|compound|assay|specimen|trial results|proprietary|white paper|design document|r&d|research and development|results|dataset|protocol|samples|statistical|analysis|forschung|recherche|investigación|ricerca|pesquisa|onderzoek|forskning|badania|研究"},
	{"doc.perf.strong", "performance review|performance rating|performance improvement plan|disciplinary action|written warning|terminated for|termination for cause|dismissed for|annual appraisal|final warning|performance appraisal|leistungsbeurteilung|abmahnung|mitarbeiterbeurteilung|évaluation annuelle|entretien d'évaluation|licenciement pour|evaluación de desempeño|valutazione della performance|avaliação de desempenho|beoordelingsgesprek|medarbetarsamtal|ocena okresowa|人事評価|考課|绩效考核|绩效评估"},
	{"doc.perf.weak", "exceeds expectations|meets expectations|below expectations|needs improvement|rating|manager feedback|promotion|underperform|review cycle|pip|probation|warning|misconduct|absenteeism|goals|objectives|strengths|weaknesses"},
	{"doc.net.strong", "interface gigabitethernet|interface ethernet|interface vlan|enable secret|enable password|access-list|ip route|router ospf|router bgp|line vty|snmp-server community|crypto isakmp|crypto ipsec|set security|config firewall policy|/ip address add|switchport mode|spanning-tree|ip access-group|set interfaces|set protocols|set system|username admin privilege|service password-encryption|no ip domain-lookup|ntp server|logging host"},
	{"doc.net.weak", "vlan|hostname|ospf|bgp|acl|vty|trunk|snmp|tacacs|radius|netmask|gateway|route-map|prefix-list|nat|firewall|policy-map|class-map|ip address|shutdown|description|switchport"},
	{"doc.code.kw", "if (|for (|while (|} else|else {|return;|function (|function(|def |elif |import {|import (|from . import|import java.|import os|import sys|package main|func (|func main|fn main|#include <|#define |public static|private static|public class|public void|private void|console.log(|system.out.|println!(|printf(|=> {|async function|const {|let mut|self.|this.|std::|:= |__init__|@override|try {|catch (|except |lambda |using system|$this->|require_once|cout <<|fmt.println|<?php|#!/usr|#!/bin|select * from|insert into|create table|end if|end function|elseif|endif|strcmp(|malloc(|nullptr|undefined|typeof|=== |!== "},
}

func docSpecs() []docSpec {
	return []docSpec{
		{class: "legal.privileged", id: "legal.privileged/terms", title: "Privileged communication", explain: "Attorney-client privilege and work-product wording, with weaker legal vocabulary as support.", prior: -4.5, minBytes: 80,
			groups: []termGroup{{"doc.priv.strong", 3.2, "privilege wording", 3}, {"doc.priv.weak", 0.9, "legal vocabulary", 4}}, minGroups: 1},
		{class: "legal.contract", id: "legal.contract/terms", title: "Contract", explain: "Clause language and defined-term vocabulary typical of contracts, statements of work and NDAs.", prior: -5.0, minBytes: 200,
			groups: []termGroup{{"doc.contract.strong", 2.0, "contract clause terms", 6}, {"doc.contract.weak", 0.45, "contract vocabulary", 6}}, minGroups: 2},
		{class: "business.financial_forecast", id: "business.financial_forecast/terms", title: "Unreleased financial results", explain: "Forecast, guidance and pre-release wording together with financial measures and amounts.", prior: -5.0, minBytes: 120,
			groups: []termGroup{{"doc.fin.strong", 2.0, "pre-release or forecast wording", 4}, {"doc.fin.weak", 0.5, "financial measures", 6}, {"money.cur", 0.3, "currency amounts", 3}}, minGroups: 2},
		{class: "business.merger_acquisition", id: "business.merger_acquisition/terms", title: "Deal material", explain: "Merger, acquisition and divestiture wording with deal-process vocabulary.", prior: -5.0, minBytes: 120,
			groups: []termGroup{{"doc.ma.strong", 2.4, "deal terms", 5}, {"doc.ma.weak", 0.5, "deal vocabulary", 5}}, minGroups: 2},
		{class: "ip.export_controlled", id: "ip.export_controlled/terms", title: "Export controlled data", explain: "ITAR, EAR and export-classification markings in running text.", prior: -4.0, minBytes: 40,
			groups: []termGroup{{"doc.exp.strong", 3.4, "export control markings", 3}, {"doc.exp.weak", 0.8, "export vocabulary", 3}}, minGroups: 1},
		{class: "ip.research", id: "ip.research/terms", title: "Research material", explain: "Unpublished-research, patent and laboratory wording together with research vocabulary.", prior: -5.0, minBytes: 160,
			groups: []termGroup{{"doc.res.strong", 2.6, "unpublished or patent wording", 4}, {"doc.res.weak", 0.7, "research vocabulary", 8}}, minGroups: 2},
		{class: "employment.performance", id: "employment.performance/terms", title: "Performance review", explain: "Appraisal, rating and disciplinary wording.", prior: -4.5, minBytes: 60,
			groups: []termGroup{{"doc.perf.strong", 2.4, "appraisal or disciplinary wording", 3}, {"doc.perf.weak", 0.6, "review vocabulary", 5}}, minGroups: 1},
		{class: "network.device_config", id: "network.device_config/terms", title: "Network device configuration", explain: "Router, switch and firewall configuration statements.", prior: -4.5, minBytes: 60,
			groups: []termGroup{{"doc.net.strong", 1.9, "device configuration statements", 6}, {"doc.net.weak", 0.35, "networking vocabulary", 6}}, minGroups: 1},
	}
}

func documentDetectors() []*detector {
	var out []*detector
	for _, sp := range docSpecs() {
		out = append(out, sp.detector())
	}
	out = append(out, confidentialMarkingDetector(), sourceCodeDetector())
	return out
}

func (sp docSpec) detector() *detector {
	return newDetector(sp.id, "context", sp.title, sp.explain, 0, []string{sp.class}, func(c *ctx, emit func(classify.Match)) {
		for _, v := range c.valueSpans(sp.class) {
			e := newEv(-2.0)
			c.fieldEvInfo(e, sp.class, false, v.f)
			c.testFieldEv(e)
			c.report(emit, sp.class, v.a, v.b, e, 0.9)
		}
		if len(c.text) < sp.minBytes || !c.hasHits() {
			return
		}
		e := newEv(sp.prior)
		contributing := 0
		for _, g := range sp.groups {
			hs := c.hitsOf(g.set)
			if len(hs) == 0 {
				continue
			}
			distinct := map[int]int{}
			for _, h := range hs {
				distinct[h.Pat]++
			}
			// Deterministic order: by pattern index.
			pats := make([]int, 0, len(distinct))
			for p := range distinct {
				pats = append(pats, p)
			}
			for i := 1; i < len(pats); i++ {
				for j := i; j > 0 && pats[j] < pats[j-1]; j-- {
					pats[j], pats[j-1] = pats[j-1], pats[j]
				}
			}
			w, f := 0.0, 1.0
			n := 0
			for _, p := range pats {
				if n >= g.maxN {
					break
				}
				w += g.weight * f
				if r := distinct[p]; r > 1 {
					w += 0.2 * g.weight * float64(min(r-1, 3)) * f
				}
				f *= 0.8
				n++
			}
			if w > 0 {
				e.pos("context_term", itoa(len(distinct))+" distinct "+g.label+" terms", w)
				contributing++
			}
		}
		if contributing < sp.minGroups {
			return
		}
		if c.field != nil && c.field.test {
			e.test("test_context", "field or container name marks sample data")
		}
		e.labelled = true
		a, b := trimSpan(c.text, 0, len(c.text))
		c.report(emit, sp.class, a, b, e, 0.95)
	})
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
			if n == 1 && len(c.hitsOf("doc.priv.strong")) >= 2 {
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
		e := newEv(-5.0)
		code := c.in.Kind == "code"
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
		if len(distinct) < 3 && (!code || len(distinct) < 2) && codeLines < 3 {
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

var codeLineRe = regexp.MustCompile(`^\s*(?:(?:def|func|fn|function|class|struct|interface|impl|public|private|static|const|let|var|int|void|char|double|float|long|bool|size_t|unsigned|package|import|from|using|namespace|template)\b.*[({:;,]\s*$|(?:if|for|while|else|elif|switch|case|try|catch|return|break|continue)\b[^\n]*(?:[{:;)]|\bin\b)\s*$|return\b[^\n.]{1,40}$|[A-Za-z_][A-Za-z0-9_.\[\]]*\s*(?:\+=|-=|\*=|:=|==)\s*[^\n]+$|[A-Za-z_][A-Za-z0-9_]*\s*=\s*[A-Za-z_][A-Za-z0-9_.]*\([^\n]*\)\s*;?$|\}\s*$)`)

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
