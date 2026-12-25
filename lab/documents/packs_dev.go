package documents

// Signature, footer and quoted reply pieces for the dev split. The test split
// has its own, written separately in test_packs.go.
func init() {
	registerPacks("dev", map[string]pack{
		"en-US": {
			sig:   "Best regards,\n§person#7§\nSenior Analyst, §org§\n§phone#7§ | §email#7§",
			disc:  "@footer This message and any attachments are meant only for the person named above. If it reached you by mistake, tell the sender and delete it.",
			quote: "On §date§, §person#8§ wrote:\n> Can you confirm the numbers before Friday? I would like to close this out.\n> Thanks, §person#8§",
			note:  "Hi,\n\nattached is the file we talked about. Tell me if anything looks off.\n\n§person#7§",
		},
		"en-GB": {
			sig:   "Kind regards\n\n§person#7§\nOperations Manager | §org§\nT: §phone#7§\nE: §email#7§",
			disc:  "@footer Confidential. This email is intended for the addressee only and may be privileged. Registered in England; please consider the environment before printing.",
			quote: "On §date§ §person#8§ wrote:\n> Apologies for the delay, I've been out of the office. Could you resend the latest draft when you get a moment?\n> Cheers,\n> §person#8§",
			note:  "Dear all,\n\nPlease find the document attached for your review. I'll be back at my desk on Monday.\n\nRegards\n§person#7§",
		},
		"en-IN": {
			sig:   "Thanks & regards,\n§person#7§\nManager - Administration\n§org§\nMob: §phone#7§ | Email: §email#7§",
			disc:  "@footer This e-mail is confidential and for the use of the addressee only. Kindly do the needful if received in error and inform the sender.",
			quote: "On §date§, §person#8§ wrote:\n> Sir, kindly revert at the earliest as the matter is pending since last week.\n> Regards, §person#8§",
			note:  "Dear Sir/Madam,\n\nKindly find attached the required document for your perusal and necessary action.\n\nThanks,\n§person#7§",
		},
		"de": {
			sig:   "Mit freundlichen Grüßen\n\n§person#7§\nTeamleitung Verwaltung, §org§\nTel. §phone#7§\n§email#7§",
			disc:  "@footer Diese E-Mail kann vertrauliche Informationen enthalten. Wenn Sie nicht der richtige Adressat sind, informieren Sie bitte den Absender und löschen Sie die Nachricht.",
			quote: "Am §date§ schrieb §person#8§:\n> Könnten Sie mir die Unterlagen bis Mittwoch schicken? Ich brauche sie für die Besprechung.\n> Danke und Gruß, §person#8§",
			note:  "Guten Tag,\n\nanbei die besprochene Datei. Melden Sie sich gern, falls etwas fehlt.\n\n§person#7§",
		},
		"fr": {
			sig:   "Cordialement,\n\n§person#7§\nResponsable administratif — §org§\nTél. : §phone#7§\n§email#7§",
			disc:  "@footer Ce message est confidentiel et destiné exclusivement à son destinataire. Si vous l'avez reçu par erreur, merci de le signaler à l'expéditeur et de le supprimer.",
			quote: "Le §date§, §person#8§ a écrit :\n> Bonjour, pouvez-vous me confirmer la date de la réunion ? Je dois prévenir l'équipe.\n> Bien à vous, §person#8§",
			note:  "Bonjour,\n\nvous trouverez ci-joint le document dont nous avons parlé. N'hésitez pas à me dire s'il manque quelque chose.\n\n§person#7§",
		},
		"es": {
			sig:   "Un saludo,\n\n§person#7§\nDepartamento de Administración · §org§\nTel.: §phone#7§ · §email#7§",
			disc:  "@footer Este mensaje es confidencial y está dirigido solo a su destinatario. Si lo ha recibido por error, avise al remitente y bórrelo, por favor.",
			quote: "El §date§, §person#8§ escribió:\n> Hola, ¿me puedes pasar el documento firmado antes del jueves? Lo necesito para la gestoría.\n> Gracias, §person#8§",
			note:  "Hola,\n\nte adjunto el documento que comentamos. Dime si falta algo.\n\n§person#7§",
		},
		"pt": {
			sig:   "Atenciosamente,\n\n§person#7§\nCoordenação Administrativa — §org§\nTel.: §phone#7§ | §email#7§",
			disc:  "@footer Esta mensagem é confidencial e destina-se apenas ao destinatário indicado. Se a recebeu por engano, avise o remetente e apague-a.",
			quote: "Em §date§, §person#8§ escreveu:\n> Bom dia, conseguiria me mandar o comprovante até amanhã? Preciso anexar ao processo.\n> Obrigada, §person#8§",
			note:  "Bom dia,\n\nsegue em anexo o documento combinado. Qualquer dúvida, é só avisar.\n\n§person#7§",
		},
		"it": {
			sig:   "Cordiali saluti,\n\n§person#7§\nUfficio Amministrazione, §org§\nTel. §phone#7§ — §email#7§",
			disc:  "@footer Il presente messaggio è riservato e destinato esclusivamente al destinatario. Se lo avete ricevuto per errore, vi preghiamo di avvisare il mittente e di cancellarlo.",
			quote: "Il §date§ §person#8§ ha scritto:\n> Buongiorno, può inviarmi il modulo compilato entro venerdì? Grazie in anticipo.\n> Saluti, §person#8§",
			note:  "Buongiorno,\n\nin allegato il documento di cui abbiamo parlato. Mi faccia sapere se manca qualcosa.\n\n§person#7§",
		},
		"nl": {
			sig:   "Met vriendelijke groet,\n\n§person#7§\nTeamleider Administratie | §org§\nT §phone#7§ | E §email#7§",
			disc:  "@footer Dit bericht is vertrouwelijk en uitsluitend bestemd voor de geadresseerde. Heeft u het per ongeluk ontvangen, meld dat dan aan de afzender en verwijder het.",
			quote: "Op §date§ schreef §person#8§:\n> Hoi, kun je me het getekende exemplaar voor donderdag sturen? Dan kan het mee naar de notaris.\n> Groet, §person#8§",
			note:  "Beste,\n\nin de bijlage vind je het besproken document. Laat gerust weten als er iets ontbreekt.\n\n§person#7§",
		},
		"pl": {
			sig:   "Z poważaniem,\n\n§person#7§\nKierownik administracji, §org§\ntel. §phone#7§, §email#7§",
			disc:  "@footer Wiadomość jest poufna i przeznaczona wyłącznie dla adresata. Jeśli dotarła do Państwa omyłkowo, prosimy o poinformowanie nadawcy i jej usunięcie.",
			quote: "W dniu §date§ §person#8§ napisał(a):\n> Dzień dobry, proszę o potwierdzenie terminu spotkania. Muszę zarezerwować salę.\n> Pozdrawiam, §person#8§",
			note:  "Dzień dobry,\n\nw załączeniu przesyłam omawiany dokument. Proszę dać znać, jeśli czegoś brakuje.\n\n§person#7§",
		},
		"sv": {
			sig:   "Vänliga hälsningar,\n\n§person#7§\nAdministrativ chef, §org§\nTel. §phone#7§ | §email#7§",
			disc:  "@footer Detta meddelande är konfidentiellt och endast avsett för mottagaren. Om du fått det av misstag, meddela avsändaren och radera det.",
			quote: "Den §date§ skrev §person#8§:\n> Hej! Kan du skicka underlaget före torsdag? Jag behöver det till mötet.\n> Tack på förhand, §person#8§",
			note:  "Hej,\n\nhär kommer filen vi pratade om. Hör av dig om något saknas.\n\n§person#7§",
		},
		"ja": {
			sig:   "何卒よろしくお願い申し上げます。\n\n§person#7§\n§org§ 総務部\nTEL：§phone#7§ ／ §email#7§",
			disc:  "@footer 本メールは宛先の方のみを対象とした機密情報を含みます。誤って受信された場合は、送信者に連絡のうえ削除してください。",
			quote: "§date§ §person#8§ さんのメール：\n> お世話になっております。先日の資料を今週中にご送付いただけますでしょうか。\n> 以上、§person#8§",
			note:  "お疲れさまです。\n\n先日ご相談した資料を添付いたします。不足がありましたらお知らせください。\n\n§person#7§",
		},
		"zh": {
			sig:   "此致\n敬礼！\n\n§person#7§\n§org§ 行政部\n电话：§phone#7§　邮箱：§email#7§",
			disc:  "@footer 本邮件及其附件仅供收件人使用，可能包含保密信息。如您误收，请立即通知发件人并删除。",
			quote: "§date§，§person#8§ 写道：\n> 您好，请于本周五前把盖章后的文件发给我，财务这边需要归档。\n> 谢谢，§person#8§",
			note:  "您好，\n\n随信附上我们讨论过的文件，请查收。如有缺漏请告知。\n\n§person#7§",
		},
		"hi": {
			sig:   "सादर,\n\n§person#7§\nप्रशासन विभाग, §org§\nफ़ोन: §phone#7§ | ईमेल: §email#7§",
			disc:  "@footer यह संदेश गोपनीय है और केवल प्राप्तकर्ता के लिए है। यदि यह आपको गलती से मिला है तो कृपया प्रेषक को सूचित करें और इसे हटा दें।",
			quote: "§date§ को §person#8§ ने लिखा:\n> नमस्ते, कृपया शुक्रवार तक हस्ताक्षरित प्रति भेज दें। फ़ाइल में लगानी है।\n> धन्यवाद, §person#8§",
			note:  "नमस्कार,\n\nजिस दस्तावेज़ पर बात हुई थी वह संलग्न है। कुछ कमी हो तो बताइएगा।\n\n§person#7§",
		},
		"ar": {
			sig:   "مع خالص التحية،\n\n§person#7§\nإدارة الشؤون الإدارية، §org§\nهاتف: §phone#7§ | البريد: §email#7§",
			disc:  "@footer هذه الرسالة سرية وموجهة للمرسل إليه فقط. إذا وصلتك عن طريق الخطأ فيرجى إبلاغ المرسل وحذفها.",
			quote: "في §date§ كتب §person#8§:\n> السلام عليكم، هل يمكنك إرسال النسخة الموقعة قبل يوم الخميس؟ نحتاجها للأرشيف.\n> شكراً، §person#8§",
			note:  "السلام عليكم،\n\nمرفق المستند الذي تحدثنا عنه. أخبرني إن كان ينقصه شيء.\n\n§person#7§",
		},
	})
}

func init() {
	todos["dev"] = map[string]string{
		"en-US": "TODO: move these credentials into the vault before the next release",
		"en-GB": "NB: temporary until the colo move is finished, then tidy up",
		"en-IN": "pls do not change this without informing the infra team",
		"de":    "TODO: Zugangsdaten später in den Tresor verschieben, nicht einchecken",
		"fr":    "À faire : sortir ces identifiants du dépôt avant la mise en production",
		"es":    "OJO: provisional, hay que quitar esto del repositorio antes de la entrega",
		"pt":    "FIXME: tirar essa senha do código antes de subir para produção",
		"it":    "ATTENZIONE: valori provvisori, da spostare fuori dal repository",
		"nl":    "LET OP: tijdelijk, haal dit voor de oplevering uit de repository",
		"pl":    "UWAGA: tymczasowo, przed wdrożeniem przenieść poza repozytorium",
		"sv":    "OBS: tillfälligt, flytta bort innan leverans",
		"ja":    "注意：一時的な設定。リリース前にリポジトリから外すこと",
		"zh":    "注意：临时配置，上线前必须从仓库中移除",
		"hi":    "ध्यान दें: अस्थायी सेटिंग, रिलीज़ से पहले इसे हटाना है",
		"ar":    "تنبيه: إعداد مؤقت، يجب إزالته من المستودع قبل الإطلاق",
	}
}
