package detect

import (
	"github.com/ctlplne/datactl/internal/classify"
	"strings"
	"testing"
)

func TestConfidentialMarking(t *testing.T) {
	pos := []genreCase{
		{"en", "CONFIDENTIAL\n\nQuarterly planning notes for the team."},
		{"en", "Planning notes for the team.\nInternal Use Only"},
		{"en", "STRICTLY CONFIDENTIAL - DO NOT DISTRIBUTE\n\nAgenda for the steering group."},
		{"en", "Company Confidential\nProduct roadmap 2026"},
		{"en", "Notes for the board.\n\nPage 3 of 3 - Proprietary and Confidential"},
		{"en", "Classification: Internal\nOwner: Finance\nBudget file for review."},
		{"en", "TOP SECRET//NOFORN\nBriefing summary."},
		{"de", "STRENG VERTRAULICH\nProtokoll der Sitzung"},
		{"de", "Vertraulich - nur für den internen Gebrauch\n\nProjektstatus März"},
		{"fr", "CONFIDENTIEL - USAGE INTERNE UNIQUEMENT\n\nCompte rendu de la réunion"},
		{"es", "ESTRICTAMENTE CONFIDENCIAL\nActa de la reunión"},
		{"pt", "CONFIDENCIAL - APENAS USO INTERNO\n\nAta da reunião"},
		{"it", "RISERVATO - SOLO USO INTERNO\nVerbale della riunione"},
		{"nl", "VERTROUWELIJK - ALLEEN INTERN GEBRUIK\n\nNotulen van de vergadering"},
		{"pl", "POUFNE\nProtokół ze spotkania zarządu"},
		{"sv", "KONFIDENTIELLT - ENDAST INTERN ANVÄNDNING\n\nMötesanteckningar"},
		{"ja", "社外秘\n\n第3四半期の計画メモ"},
		{"zh", "机密\n\n项目会议纪要"},
		{"hi", "गोपनीय\n\nबैठक का कार्यवृत्त"},
		{"ar", "سري\n\nمحضر الاجتماع"},
	}
	neg := []genreCase{
		{"en", strings.Repeat("The team agreed that the meeting notes were not secret at all and could be shared widely. ", 12) + "Everything here is confidential only in the sense of manners." + strings.Repeat(" More ordinary text follows in this paragraph about lunch plans for everyone. ", 12)},
		{"en", "This document is not confidential.\nPlease share."},
		{"en", "Why we keep a confidential tip line: employees can report concerns safely. Read more about our whistleblower policy."},
		{"en", "AWS_SECRET_ACCESS_KEY is read from the environment and must never be logged."},
		{"en", "The secret ingredient in the sauce is smoked paprika; nobody told the guests."},
		{"en", "Restricted parking applies on weekdays between 9 and 5 in this lot."},
		{"en", "Top secret recipes of the old bakery are published in this cookbook for everyone."},
		{"en", "Confidential computing uses hardware enclaves to protect data in use; this article explains the idea."},
		{"en", "Private and confidential matters were discussed at the AGM, which is open to the press and the public."},
		{"en", "Release notes 4.2\n- internal refactor of the parser\n- fix for the restricted mode flag\n- docs"},
		{"de", "Das Geheimnis der Sauce ist geräucherter Paprika; niemand hat es den Gästen verraten, es steht aber im Kochbuch."},
		{"fr", "Le secret de la sauce est le paprika fumé ; la recette est publiée dans ce livre de cuisine."},
		{"es", "El ingrediente secreto de la salsa es pimentón ahumado; la receta se publica en este libro."},
		{"ja", "この記事は機密情報の扱い方を一般向けに解説するもので、内容はすべて公開されています。"},
		{"zh", "本文介绍如何保管机密文件的一般常识，内容全部公开，欢迎转载。"},
		{"pl", "Tajemnicą sosu jest wędzona papryka; przepis jest opublikowany w tej książce kucharskiej dla wszystkich."},
	}
	for i, c := range pos {
		m, ok := best(findGenreAndMarking(c.text), "business.confidential_marking")
		if !ok || m.Confidence < DefaultThreshold {
			t.Errorf("marking positive %d (%s) not found: %.2f", i, c.lang, m.Confidence)
		}
	}
	for i, c := range neg {
		for _, m := range findAll(inputOf(c.text)) {
			if m.Class == "business.confidential_marking" && m.Confidence >= DefaultThreshold {
				t.Errorf("marking negative %d (%s) reported at %.2f %v", i, c.lang, m.Confidence, m.Signals)
			}
		}
	}
}

func findGenreAndMarking(text string) []classify.Match { return findAll(inputOf(text)) }
