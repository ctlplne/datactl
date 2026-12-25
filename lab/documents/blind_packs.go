package documents

// Do not read this file if you work on detectors. It holds the replies and
// attachment notes that surround documents of the blind split.

func init() {
	registerPacks("blind", map[string]pack{
		"en-US": {quote: "> On §date§ §person#8§ wrote: can you look at this before Friday?", note: "Attached as discussed. Let me know if it opens correctly."},
		"en-GB": {quote: "> Did you get a chance to see the attached? Ta, §person#8§", note: "Please find the file attached, as requested on the phone."},
		"en-IN": {quote: "> Kindly revert at the earliest, the same is pending from our side.", note: "PFA the document, do the needful and confirm."},
		"de":    {quote: "> Am §date§ schrieb §person#8§: Bitte kurz prüfen und zurückmelden.", note: "Anbei die Datei, wie telefonisch besprochen."},
		"fr":    {quote: "> Le §date§, §person#8§ a écrit : merci de vérifier avant la fin de semaine.", note: "Veuillez trouver le document en pièce jointe."},
		"es":    {quote: "> El §date§ §person#8§ escribió: ¿puedes revisarlo cuando tengas un momento?", note: "Te adjunto el archivo que comentamos."},
		"pt":    {quote: "> Em §date§, §person#8§ escreveu: segue para sua análise.", note: "Segue em anexo o documento combinado."},
		"it":    {quote: "> Il §date§ §person#8§ ha scritto: puoi dare un'occhiata entro venerdì?", note: "In allegato il file di cui parlavamo."},
		"nl":    {quote: "> Op §date§ schreef §person#8§: kun je hier even naar kijken?", note: "Hierbij het bestand dat we bespraken."},
		"pl":    {quote: "> W dniu §date§ §person#8§ napisał(a): proszę o szybkie sprawdzenie.", note: "W załączeniu plik, o którym rozmawialiśmy."},
		"sv":    {quote: "> Den §date§ skrev §person#8§: kan du titta på det här innan fredag?", note: "Se bifogad fil enligt vårt samtal."},
		"ja":    {quote: "> §date§ に §person#8§ さんが書きました：ご確認をお願いします。", note: "お電話の件、添付ファイルをご確認ください。"},
		"zh":    {quote: "> §date§，§person#8§ 写道：请在周五前确认。", note: "附件为电话中提到的文件，请查收。"},
		"hi":    {quote: "> §date§ को §person#8§ ने लिखा: कृपया शुक्रवार तक देख लें।", note: "बातचीत के अनुसार फ़ाइल संलग्न है।"},
		"ar":    {quote: "> بتاريخ §date§ كتب §person#8§: أرجو المراجعة قبل يوم الخميس.", note: "مرفق الملف الذي تحدثنا عنه."},
	})
}
