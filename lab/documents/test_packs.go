// Source of the test split's signature, footer and quoted reply wording.
//
// PEOPLE WHO WORK ON DETECTORS MUST NOT READ THIS FILE OR ANY OTHER FILE WHOSE
// NAME STARTS WITH test_. The test split exists to measure detectors on
// wording their authors have not seen. Reading these sources, or tuning a
// detector against the files they produce, ends the independence of the
// split. The dev split (every other source file in this package) is the one to
// read and tune against.

package documents

func init() {
	registerPacks("test", map[string]pack{
		"en-US": {
			sig:   "Thanks again,\n§person#7§\nFinance Operations @ §org§\nDirect: §phone#7§ / §email#7§",
			disc:  "@footer Privileged and confidential. Not for onward distribution. If you are not the intended reader please notify the sender immediately and purge all copies.",
			quote: "On §date§ §person#8§ <§email#8§> wrote:\n> Circling back on this - any update from your side? Legal is waiting on it.\n> -- §person#8§",
			note:  "Morning,\n\nsee attached. I redacted nothing, so please keep it internal.\n\n- §person#7§",
		},
		"en-GB": {
			sig:   "With best wishes,\n§person#7§ (Mrs)\nHead of Compliance, §org§\nMobile §phone#7§ · §email#7§",
			disc:  "@footer This communication is for the named recipient only and may contain information that is legally privileged. Please delete it if it has reached you in error.",
			quote: "§person#8§ wrote on §date§:\n> Just a gentle nudge about the signed copy - the auditors are asking again.\n> Best, §person#8§",
			note:  "Hello,\n\nthe paperwork you asked for is attached. Shout if the scan is unreadable.\n\n§person#7§",
		},
		"en-IN": {
			sig:   "Warm regards,\n§person#7§\nSr. Executive - Operations | §org§\nPh: §phone#7§ || §email#7§",
			disc:  "@footer Disclaimer: the information in this mail is proprietary. Unauthorised disclosure, copying or distribution is strictly prohibited.",
			quote: "§person#8§ wrote on §date§:\n> Please share the scanned copy today itself. Our manager is asking repeatedly.\n> Thanks and regards, §person#8§",
			note:  "Hello Team,\n\nPFA the file as discussed on call. Please confirm receipt.\n\nRegards,\n§person#7§",
		},
		"de": {
			sig:   "Viele Grüße aus der Zentrale\n§person#7§\n§org§ · Rechnungswesen\nDurchwahl §phone#7§ · §email#7§",
			disc:  "@footer Diese Nachricht ist ausschließlich für den genannten Empfänger bestimmt. Wer sie irrtümlich erhält, ist zur Löschung und zur Mitteilung an den Absender verpflichtet.",
			quote: "§person#8§ schrieb am §date§:\n> Ich habe den Anhang nicht öffnen können, schickst du ihn bitte noch einmal?\n> Gruß §person#8§",
			note:  "Hallo zusammen,\n\ndie Unterlagen hängen an. Bitte nur intern verwenden.\n\n§person#7§",
		},
		"fr": {
			sig:   "Bien cordialement,\n§person#7§\nService juridique de §org§\n§phone#7§ — §email#7§",
			disc:  "@footer Les informations contenues dans ce courriel sont confidentielles. Si vous n'en êtes pas le destinataire, merci de le détruire et de prévenir l'expéditeur.",
			quote: "Le §date§, §person#8§ a écrit :\n> Auriez-vous une minute pour valider la dernière version ? Nous devons la transmettre demain.\n> Merci d'avance, §person#8§",
			note:  "Bonjour à tous,\n\nci-joint le dossier complet. Merci de le garder en interne.\n\n§person#7§",
		},
		"es": {
			sig:   "Saludos cordiales,\n§person#7§\nÁrea de Cumplimiento · §org§\nTfno. §phone#7§ | §email#7§",
			disc:  "@footer Aviso legal: este correo y sus adjuntos son confidenciales. Si lo ha recibido sin ser el destinatario, elimínelo y comuníqueselo al remitente.",
			quote: "El §date§ §person#8§ escribió:\n> ¿Habéis podido revisar el borrador? Lo necesitamos para el comité del martes.\n> Un abrazo, §person#8§",
			note:  "Buenas,\n\nadjunto lo que pedisteis. Os ruego que no lo reenviéis.\n\n§person#7§",
		},
		"pt": {
			sig:   "Abraços,\n§person#7§\nJurídico — §org§\nCel. §phone#7§ / §email#7§",
			disc:  "@footer Aviso: esta mensagem pode conter informação reservada. Caso não seja o destinatário, apague-a e avise quem a enviou.",
			quote: "Em §date§, §person#8§ escreveu:\n> Você viu o contrato que enviei? Preciso da sua resposta até sexta.\n> Obrigado, §person#8§",
			note:  "Olá, pessoal,\n\nsegue o arquivo que combinamos. Por favor, não encaminhem.\n\n§person#7§",
		},
		"it": {
			sig:   "A presto,\n§person#7§\nAmministrazione, §org§\nCell. §phone#7§ — §email#7§",
			disc:  "@footer Questa e-mail è riservata e destinata solo al destinatario indicato. Chi la riceve per errore è pregato di cancellarla e di avvisare il mittente.",
			quote: "Il giorno §date§ §person#8§ ha scritto:\n> Hai potuto guardare la bozza? Servirebbe una risposta entro lunedì.\n> Grazie, §person#8§",
			note:  "Ciao a tutti,\n\nallego il documento richiesto. Vi prego di non inoltrarlo.\n\n§person#7§",
		},
		"nl": {
			sig:   "Hartelijke groeten,\n§person#7§\nFinanciële administratie, §org§\n§phone#7§ — §email#7§",
			disc:  "@footer Deze e-mail kan vertrouwelijke informatie bevatten en is alleen bedoeld voor de geadresseerde. Per ongeluk ontvangen? Verwijder het bericht en laat het de afzender weten.",
			quote: "§person#8§ schreef op §date§:\n> Heb je de bijlage al kunnen bekijken? De klant belt me elke dag.\n> Groetjes, §person#8§",
			note:  "Hoi allemaal,\n\nbijgaand het gevraagde stuk. Graag niet doorsturen.\n\n§person#7§",
		},
		"pl": {
			sig:   "Pozdrawiam serdecznie,\n§person#7§\nDział prawny, §org§\ntel. kom. §phone#7§ | §email#7§",
			disc:  "@footer Niniejsza wiadomość jest przeznaczona wyłącznie dla adresata. Jeżeli trafiła do Państwa przez pomyłkę, prosimy o jej usunięcie i powiadomienie nadawcy.",
			quote: "§person#8§ napisał(a) dnia §date§:\n> Czy zdążył Pan zapoznać się z projektem? Potrzebujemy odpowiedzi do środy.\n> Dziękuję, §person#8§",
			note:  "Witam,\n\nprzesyłam załączony dokument. Proszę nie przekazywać go dalej.\n\n§person#7§",
		},
		"sv": {
			sig:   "Hälsningar,\n§person#7§\nEkonomiavdelningen, §org§\nMobil §phone#7§ | §email#7§",
			disc:  "@footer Detta e-postmeddelande kan innehålla sekretessbelagd information. Om det kommit fel, vänligen radera det och meddela avsändaren.",
			quote: "§person#8§ skrev den §date§:\n> Har du hunnit titta på utkastet? Kunden väntar på besked.\n> Mvh §person#8§",
			note:  "Hej alla,\n\nhär är filen ni bad om. Skicka den inte vidare.\n\n§person#7§",
		},
		"ja": {
			sig:   "引き続きよろしくお願いいたします。\n§person#7§\n§org§　法務課\n電話 §phone#7§　メール §email#7§",
			disc:  "@footer 本メッセージは指定された宛先の方のみを対象としています。お心当たりのない場合は、送信者へのご連絡と削除をお願いします。",
			quote: "§date§ §person#8§ 様より：\n> 先日の契約書案ですが、ご確認いただけましたでしょうか。月末までに返信が必要です。\n> §person#8§",
			note:  "お世話になっております。\n\nご依頼の書類をお送りします。社外には共有しないでください。\n\n§person#7§",
		},
		"zh": {
			sig:   "顺祝商祺！\n§person#7§\n§org§ 法务部\n手机 §phone#7§　邮件 §email#7§",
			disc:  "@footer 本邮件仅限收件人阅读。若您并非预定收件人，请立即告知发件人并彻底删除，不得复制或转发。",
			quote: "§person#8§ 在 §date§ 写道：\n> 合同草稿您看过了吗？客户那边在催，希望周三前有回复。\n> §person#8§",
			note:  "各位好，\n\n您要的资料见附件，请勿外传。\n\n§person#7§",
		},
		"hi": {
			sig:   "शुभकामनाओं सहित,\n§person#7§\nविधि विभाग, §org§\nमोबाइल §phone#7§ | §email#7§",
			disc:  "@footer यह ईमेल केवल नामित प्राप्तकर्ता के लिए है। यदि आपको यह गलती से मिला हो तो कृपया इसे नष्ट करें और भेजने वाले को बताएँ।",
			quote: "§person#8§ ने §date§ को लिखा:\n> क्या आपने ड्राफ़्ट देख लिया? ग्राहक जल्दी जवाब माँग रहा है।\n> आभार, §person#8§",
			note:  "सभी को नमस्कार,\n\nमाँगा गया दस्तावेज़ संलग्न है। कृपया इसे आगे न भेजें।\n\n§person#7§",
		},
		"ar": {
			sig:   "تحياتي،\n§person#7§\nالشؤون القانونية، §org§\nجوال: §phone#7§ | §email#7§",
			disc:  "@footer هذا البريد مخصص للمستلم المذكور فقط. إذا استلمته بالخطأ فنرجو إتلافه وإبلاغ المرسل فوراً.",
			quote: "كتب §person#8§ بتاريخ §date§:\n> هل اطلعت على المسودة؟ العميل ينتظر ردنا هذا الأسبوع.\n> مع الشكر، §person#8§",
			note:  "أهلاً بالجميع،\n\nتجدون المستند المطلوب مرفقاً. يرجى عدم تداوله خارج الفريق.\n\n§person#7§",
		},
	})
	todos["test"] = map[string]string{
		"en-US": "FIXME rotate before audit, this was pasted from the wiki",
		"en-GB": "to be removed once the old estate is shut down",
		"en-IN": "temporary entry, ask devops before editing",
		"de":    "Achtung: nur für die Testumgebung, vor Livegang entfernen",
		"fr":    "Provisoire : à supprimer après la migration vers le nouveau coffre",
		"es":    "Pendiente: mover a variables de entorno antes de publicar",
		"pt":    "Atenção: valor de teste, remover antes do deploy",
		"it":    "Da fare: spostare nel gestore dei segreti prima del rilascio",
		"nl":    "Let op: tijdelijke waarde, voor livegang verwijderen",
		"pl":    "Do usunięcia przed wdrożeniem na produkcję",
		"sv":    "Tillfälligt värde, ta bort före driftsättning",
		"ja":    "本番反映前に削除すること（検証用の値）",
		"zh":    "测试用值，正式发布前务必删除",
		"hi":    "परीक्षण हेतु अस्थायी मान, लाइव होने से पहले हटाएँ",
		"ar":    "قيمة تجريبية، تحذف قبل النشر الفعلي",
	}
}
