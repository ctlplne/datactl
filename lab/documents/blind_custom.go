package documents

// Do not read this file if you work on detectors. It holds the notebook and
// chat export writers of the blind split of the document corpus, with the
// messages they are made from.

import (
	"fmt"
	"strings"
)

func init() {
	bcustom("notebook_customer_rows", "eng", "restricted", 16, []string{"en-US", "en-GB", "de", "fr", "ja", "es"}, fm("ipynb"), notebook)
	bcustom("chat_export", "corp", "confidential", 28, []string{"en-US", "en-GB", "fr", "pl", "de", "ja", "es", "pt", "it", "ar"}, fm("json ndjson"), chatExport)
}

var notebookText = map[string][3]string{
	"en": {"# Churn check", "Quick look at the customers who left last month.", "last month's leavers"},
	"de": {"# Abwanderung prüfen", "Kurzer Blick auf die Kunden, die letzten Monat gekündigt haben.", "Kündiger"},
	"fr": {"# Analyse du churn", "Un coup d'oeil aux clients partis le mois dernier.", "clients partis"},
	"ja": {"# 解約者の確認", "先月解約したお客様をざっと確認。", "解約者"},
	"es": {"# Revisión de bajas", "Vistazo rápido a los clientes que se dieron de baja el mes pasado.", "bajas"},
}

func notebook(g *G) []byte {
	g.typos = false
	g.region = "body"
	tx, ok := notebookText[g.L.Base]
	if !ok {
		tx = notebookText["en"]
	}
	n := g.R.Range(3, 6)
	out := []string{"      name                 email                phone\n"}
	for i := 0; i < n; i++ {
		k := fmt.Sprint(i + 1)
		out = append(out, fmt.Sprintf("%d  %s   %s   %s\n", i, g.Vn("person", k), g.Vn("email", k), g.Vn("phone", k)))
	}
	key := g.Vn("aikey", "1")
	cells := []map[string]any{
		{"cell_type": "markdown", "metadata": map[string]any{}, "source": []string{tx[0] + "\n", tx[1]}},
		{"cell_type": "code", "execution_count": 1, "metadata": map[string]any{}, "outputs": []any{}, "source": []string{"import pandas as pd\n", "KEY = \"" + key + "\"\n", "df = pd.read_csv('customers.csv')"}},
		{"cell_type": "code", "execution_count": 2, "metadata": map[string]any{}, "source": []string{"df.head()  # " + tx[2]},
			"outputs": []any{map[string]any{"name": "stdout", "output_type": "stream", "text": out}}},
		{"cell_type": "markdown", "metadata": map[string]any{}, "source": []string{"Next: join with the tickets table."}},
	}
	nb := map[string]any{"cells": cells, "metadata": map[string]any{"kernelspec": map[string]any{"display_name": "Python 3", "language": "python", "name": "python3"}}, "nbformat": 4, "nbformat_minor": 5}
	return jsonBytes(nb, true)
}

// chatLines are messages: "speaker|text". Speakers are persons 1 to 3.
var chatLines = map[string][]string{
	"en-US": {"1|hey did you get the new vpn thing working?", "2|yes! user is §user#2§ and pw §passwd§, they said change it later", "1|thx. also can you text me the number for the vendor, §person#3§?", "2|§phone#3§", "1|perfect, lunch?"},
	"en-GB": {"1|morning, patient on bay 4 is asking for her daughter's number", "2|it's §phone#3§, name's §person#3§", "1|cheers", "3|⟦health.condition|bay 4 is §person#2§ - type 1 diabetic, remember the sugar checks⟧"},
	"fr":    {"1|tu as le rib du fournisseur ?", "2|oui : §iban#2§", "1|merci, je fais le virement ce soir", "3|n'oubliez pas la réunion de demain"},
	"pl":    {"1|czy masz numer do §person#3§?", "2|tak, §phone#3§", "1|dzięki, a mail?", "2|§email#3§"},
	"de":    {"1|Hast du die Zugangsdaten für den Drucker?", "2|Benutzer §user#2§, Kennwort §passwd§", "1|Danke dir!", "3|Bitte nicht im Kanal posten, die Daten sind sensibel."},
	"ja":    {"1|お疲れ様です。§person#3§さんの連絡先わかりますか？", "2|§phone#3§ です。", "1|ありがとうございます！", "2|メールは §email#3§ です。"},
	"es":    {"1|¿Tienes el IBAN de la clienta? §person#3§", "2|sí: §iban#3§", "1|gracias, hago la transferencia hoy", "3|ojo con el cierre de caja"},
	"pt":    {"1|Pode me passar o CPF do §person#3§ para o cadastro?", "2|§cpf#3§", "1|valeu!", "2|e o celular dele é §phone#3§"},
	"it":    {"1|ciao, hai il codice fiscale di §person#3§?", "2|§cf#3§", "1|grazie mille", "3|ricordatevi la riunione alle 15"},
	"ar":    {"1|هل لديك رقم §person#3§؟", "2|نعم، §phone#3§", "1|شكراً لك", "2|وبريده §email#3§"},
}

func chatExport(g *G) []byte {
	g.typos = false
	g.region = "body"
	lines := chatLines[g.Lang]
	var msgs []map[string]any
	for i, l := range lines {
		spk, txt, _ := strings.Cut(l, "|")
		name := g.Vn("person", spk)
		msgs = append(msgs, map[string]any{"ts": fmt.Sprintf("2025-03-%02dT%02d:%02d:00Z", g.R.Range(1, 28), g.R.Range(7, 18), g.R.Intn(60)), "user": name, "text": g.S(txt), "seq": i})
	}
	if g.Fmt == "ndjson" {
		var b []byte
		for _, m := range msgs {
			b = append(b, jsonBytes(m, false)...)
		}
		return b
	}
	return jsonBytes(map[string]any{"channel": "#" + synthSlug(g), "messages": msgs}, true)
}

func synthSlug(g *G) string { return g.pickOf("ops", "team", "sales", "general", "helpdesk") }
