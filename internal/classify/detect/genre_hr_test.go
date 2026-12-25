package detect

import "testing"

func TestGenrePerformance(t *testing.T) {
	pos := []genreCase{
		{"en", "ANNUAL PERFORMANCE REVIEW\n\nEmployee: Jo Mercer\nManager: Ines Park\nReview period: 2025\nOverall rating: meets expectations\nStrengths: reliable delivery. Areas for improvement: communication with other teams. Goals for next year: lead the migration."},
		{"en", "Performance improvement plan for Tom Healy. Over the last quarter he missed three targets and attendance fell. If there is no improvement within 60 days, further action may result, up to termination. Manager comments attached."},
		{"en", "Written warning\n\nDear Alex, this is a formal warning for repeated lateness and misconduct in the warehouse. A further breach may lead to disciplinary action. Please sign to acknowledge receipt."},
		{"en", "Mid-year review notes. Rating: below expectations. Manager feedback: missed deadlines, needs improvement on quality. We agreed on coaching and a development plan; review again in 90 days."},
		{"en", "Probation review - Ravi Singh. Strengths: quick learner. Weaknesses: punctuality. Overall: satisfactory. Recommendation: confirm employment subject to attendance improving."},
		{"en", "360 feedback summary for Maria Costa. Reviewer comments: outstanding collaboration, exceeds expectations on delivery; self-assessment higher than peers. Promotion case to be calibrated next week."},
		{"en", "1:1 notes with Dana: performance concerns on the Q3 launch; underperforms on estimates. Support provided: pairing with Lee. Failure to improve may result in a PIP."},
		{"de", "MITARBEITERBEURTEILUNG\n\nMitarbeiter: Jonas Weber\nVorgesetzte: Ines Park\nBeurteilungszeitraum: 2025\nGesamtbewertung: erfüllt die Erwartungen. Stärken: zuverlässig. Verbesserungspotenzial: Abstimmung im Team. Ziele für das nächste Jahr."},
		{"de", "Abmahnung\n\nSehr geehrter Herr Kuhn, wegen wiederholter Verspätungen erteilen wir Ihnen eine Abmahnung. Bei weiteren Verstößen kann dies zur Kündigung führen. Bitte bestätigen Sie den Erhalt."},
		{"fr", "ÉVALUATION ANNUELLE\n\nSalarié : Louis Marchand. Responsable : Ines Park. Note globale : répond aux attentes. Points forts : fiabilité. Axes d'amélioration : ponctualité. Objectifs pour l'année prochaine."},
		{"es", "EVALUACIÓN DE DESEMPEÑO\n\nEmpleado: Carlos Ruiz. Responsable: Ines Park. Calificación: cumple las expectativas. Fortalezas: fiable. Áreas de mejora: puntualidad. Objetivos para el próximo año."},
		{"pt", "AVALIAÇÃO DE DESEMPENHO\n\nColaborador: Pedro Alves. Gestor: Ines Park. Nota geral: atende às expectativas. Pontos fortes: confiável. Pontos de melhoria: pontualidade. Metas para o próximo ano."},
		{"it", "VALUTAZIONE DELLA PERFORMANCE\n\nDipendente: Luca Bianchi. Responsabile: Ines Park. Valutazione complessiva: soddisfa le aspettative. Punti di forza: affidabile. Aree di miglioramento: puntualità. Obiettivi per il prossimo anno."},
		{"nl", "BEOORDELINGSGESPREK\n\nMedewerker: Daan Smit. Leidinggevende: Ines Park. Algemene beoordeling: voldoet aan de verwachtingen. Sterke punten: betrouwbaar. Verbeterpunten: stiptheid. Doelen voor het komende jaar."},
		{"pl", "OCENA OKRESOWA\n\nPracownik: Piotr Zieliński. Przełożony: Ines Park. Ocena ogólna: spełnia oczekiwania. Mocne strony: rzetelność. Obszary do poprawy: punktualność. Cele na przyszły rok."},
		{"sv", "MEDARBETARSAMTAL\n\nMedarbetare: Erik Lund. Chef: Ines Park. Helhetsbedömning: uppfyller förväntningarna. Styrkor: pålitlig. Förbättringsområden: punktlighet. Mål för nästa år."},
		{"ja", "人事評価シート\n\n氏名：山田太郎　上司：佐藤花子　評価期間：2025年度\n総合評価：期待どおり。強み：信頼性。改善点：勤怠。来期の目標：移行を主導する。"},
		{"zh", "绩效考核表\n\n姓名：李明　主管：王芳　考核期间：2025年度\n综合评价：符合预期。优势：可靠。待改进：出勤。下一年度目标：主导迁移。"},
		{"hi", "प्रदर्शन समीक्षा\n\nकर्मचारी: राहुल शर्मा। प्रबंधक: इन्स पार्क। समग्र रेटिंग: अपेक्षाओं के अनुरूप। ताकत: विश्वसनीय। सुधार के क्षेत्र: समय की पाबंदी। अगले वर्ष के लक्ष्य।"},
	}
	neg := []genreCase{
		{"en", "We are looking for a performance marketing manager. Responsibilities include campaign rating and reviews. Requirements: five years of experience. Apply now. Equal opportunity employer."},
		{"en", "How to write a performance review: tips for managers. In this guide we cover strengths, areas for improvement and goals step by step. Read more and subscribe to our newsletter."},
		{"en", "Template: PERFORMANCE REVIEW\nEmployee: [NAME]\nManager: [NAME]\nPeriod: [DATE]\nRating: [RATING]\nStrengths: [TEXT]."},
		{"en", "HR policy: all employees must complete a review each year. This policy describes the review cycle, the rating scale and the process for a written warning. Our policy applies to all staff."},
		{"en", "Movie review: the film exceeds expectations. The acting was outstanding and the rating is five stars. Posted by Kim. Read more reviews on our blog."},
		{"en", "Restaurant rating: the service was satisfactory, food below expectations, prices fair. See more reviews. Share this."},
		{"en", "Car performance review: the engine performs well, fuel rating is B and the warranty covers three years. Improvements are planned for the next model."},
		{"en", "Team lunch notes: the manager will bring pizza. Goals for the afternoon: finish the retrospective. Strengths of the new office: bright and quiet."},
		{"en", "Wikipedia: A performance appraisal is a periodic review of an employee's job performance. See also: 360-degree feedback. References."},
		{"en", "Student report: Maria's performance in maths exceeds expectations and her attendance is excellent. Parents' evening is on Tuesday."},
		{"de", "Wir suchen eine Marketing-Managerin. Ihre Aufgaben umfassen Kampagnen und Auswertungen. Anforderungen: fünf Jahre Berufserfahrung. Bewerben Sie sich jetzt."},
		{"de", "So schreiben Sie eine Mitarbeiterbeurteilung: Tipps für Führungskräfte. In diesem Leitfaden erklären wir Stärken und Ziele Schritt für Schritt. Weiterlesen."},
		{"fr", "Nous recherchons un responsable marketing. Vos missions comprennent le suivi des campagnes. Postulez maintenant. Égalité des chances."},
		{"es", "Cómo redactar una evaluación de desempeño: consejos para gerentes. En esta guía explicamos fortalezas y objetivos paso a paso. Leer más."},
		{"it", "Come scrivere una valutazione della performance: consigli per i responsabili. In questa guida spieghiamo punti di forza e obiettivi passo dopo passo."},
		{"ja", "人事評価の書き方のコツを紹介します。この記事では強みと改善点を例えば具体例で解説します。続きを読む。"},
		{"zh", "如何撰写绩效考核：给经理的技巧。在本文中我们逐步介绍优势与目标。阅读更多。"},
		{"nl", "Wij zoeken een marketingmanager. Jouw taken omvatten campagnes. Solliciteer nu. Gelijke kansen."},
		{"pl", "Poszukujemy kierownika marketingu. Twoje obowiązki obejmują kampanie. Aplikuj teraz. Równe szanse."},
	}
	runGenre(t, "employment.performance", pos, neg)
}

func TestGenreHealthDocument(t *testing.T) {
	pos := []genreCase{
		{"en", "DISCHARGE SUMMARY\n\nPatient name: Lena Ortiz\nDate of birth: 04/12/1980\nDiagnosis: community-acquired pneumonia\nMedications: amoxicillin 500 mg twice daily\nAllergies: none known\nFollow-up in the clinic in two weeks."},
		{"en", "Progress note. Chief complaint: chest pain. History of present illness: the patient reports pain for two days, denies fever. Vital signs stable. Assessment and plan: ECG, troponin, admit for observation."},
		{"en", "Referral letter: Dear Dr Hale, I am referring Mr Tran, who presented with persistent cough. Past medical history includes asthma. Current medication: salbutamol. Examination: wheeze on auscultation. Please assess and advise."},
		{"en", "Laboratory results\nPatient: K. Novak\nHaemoglobin 11.2\nCreatinine 98\nImpression: mild anaemia. Prescription: iron tablets daily. Follow-up with the physician in four weeks."},
		{"en", "Operative report. Procedure: appendectomy. The patient tolerated the surgery well. Medications and allergies reviewed; treatment plan: oral antibiotics, wound check in the clinic."},
		{"de", "ENTLASSBRIEF\n\nPatient: Jonas Weber, geboren 03.05.1975\nDiagnose: Pneumonie\nMedikation: Amoxicillin 500 mg zweimal täglich\nAllergien: keine bekannt\nNachkontrolle in der Ambulanz in zwei Wochen."},
		{"fr", "LETTRE DE SORTIE\n\nPatient : Louis Marchand, né le 02/06/1970\nDiagnostic : pneumonie\nTraitement : amoxicilline 500 mg deux fois par jour\nAllergies : aucune connue\nSuivi en consultation dans deux semaines."},
		{"es", "INFORME DE ALTA\n\nPaciente: Carlos Ruiz, nacido el 05/07/1972\nDiagnóstico: neumonía\nMedicación: amoxicilina 500 mg dos veces al día\nAlergias: ninguna conocida\nSeguimiento en consulta en dos semanas."},
		{"pt", "RELATÓRIO DE ALTA\n\nPaciente: Pedro Alves, nascido em 06/08/1974\nDiagnóstico: pneumonia\nMedicamentos: amoxicilina 500 mg duas vezes ao dia\nAlergias: nenhuma conhecida\nAcompanhamento no ambulatório em duas semanas."},
		{"it", "LETTERA DI DIMISSIONE\n\nPaziente: Luca Bianchi, nato il 07/09/1971\nDiagnosi: polmonite\nTerapia: amoxicillina 500 mg due volte al giorno\nAllergie: nessuna nota\nControllo in ambulatorio tra due settimane."},
		{"nl", "ONTSLAGBRIEF\n\nPatiënt: Daan Smit, geboren 08-10-1973\nDiagnose: longontsteking\nMedicatie: amoxicilline 500 mg tweemaal daags\nAllergieën: geen bekend\nControle op de polikliniek over twee weken."},
		{"pl", "KARTA INFORMACYJNA\n\nPacjent: Piotr Zieliński, ur. 09.11.1976\nRozpoznanie: zapalenie płuc\nLeki: amoksycylina 500 mg dwa razy dziennie\nAlergie: brak\nKontrola w poradni za dwa tygodnie."},
		{"sv", "EPIKRIS\n\nPatient: Erik Lund, född 10-12-1978\nDiagnos: lunginflammation\nLäkemedel: amoxicillin 500 mg två gånger dagligen\nAllergier: inga kända\nUppföljning på mottagningen om två veckor."},
		{"ja", "退院サマリー\n\n患者氏名：山田太郎　生年月日：1975年5月3日\n診断名：肺炎\n処方：アモキシシリン 500 mg 1日2回\nアレルギー：なし\n外来で2週間後に経過観察。"},
		{"zh", "出院小结\n\n患者姓名：李明　出生日期：1975年5月3日\n诊断：肺炎\n用药：阿莫西林 500 mg 每日两次\n过敏史：无\n两周后门诊随访。"},
		{"hi", "डिस्चार्ज सारांश\n\nमरीज का नाम: राहुल शर्मा\nजन्म तिथि: 03/05/1975\nनिदान: निमोनिया\nदवाइयां: एमोक्सिसिलिन 500 mg दिन में दो बार\nएलर्जी: कोई नहीं\nदो सप्ताह बाद क्लिनिक में अनुवर्ती।"},
		{"ar", "ملخص الخروج\n\nاسم المريض: أحمد علي\nتاريخ الميلاد: 03/05/1975\nالتشخيص: التهاب رئوي\nالأدوية: أموكسيسيلين 500 mg مرتين يوميا\nالحساسية: لا يوجد\nمتابعة في العيادة بعد أسبوعين."},
	}
	neg := []genreCase{
		{"en", "Health blog: ten tips for a healthy heart. Eat well and exercise. For general information only; consult a doctor. Read more and subscribe to our newsletter."},
		{"en", "In this guide we explain what pneumonia is, its symptoms and treatment. For example, rest and fluids help. Learn more on our site."},
		{"en", "Template: DISCHARGE SUMMARY\nPatient name: [NAME]\nDate of birth: [DATE]\nDiagnosis: [DIAGNOSIS]\nMedications: [MEDICATIONS]."},
		{"en", "We are hiring a nurse. Responsibilities include patient care and medication rounds. Apply now. Equal opportunity employer."},
		{"en", "Press release: The hospital today announced a new clinic. Media contact: press@example.org. Physicians and nurses will see patients from Monday."},
		{"en", "Wikipedia: Pneumonia is an inflammatory condition of the lung. Diagnosis is by symptoms and imaging. See also: bronchitis, references."},
		{"en", "Recipe: allergies note - this cake contains nuts. Serve twice daily to guests. Follow-up: wash the dishes."},
		{"en", "Pet clinic opening hours: Monday to Friday. The vet can prescribe medication for your dog; book an appointment online."},
		{"en", "Meeting notes: the diagnosis tool project is late. Medications app screens need a review; patient portal launch is next week."},
		{"de", "Gesundheitsblog: zehn Tipps für ein gesundes Herz. Nur zu Informationszwecken. Konsultieren Sie einen Arzt. Weiterlesen."},
		{"fr", "Dans cet article, nous expliquons ce qu'est la pneumonie, ses symptômes et son traitement. Par exemple, le repos aide. Lire la suite."},
		{"es", "Blog de salud: diez consejos para un corazón sano. Solo con fines informativos. Consulte a un médico. Leer más."},
		{"it", "Blog della salute: dieci consigli per un cuore sano. A solo scopo informativo. Consulti un medico. Leggi di più."},
		{"ja", "この記事では肺炎の症状と治療を例えば初心者向けに解説します。続きを読む。"},
		{"zh", "在本文中我们介绍肺炎的症状和治疗，例如休息。阅读更多。"},
		{"nl", "In dit artikel leggen we uit wat longontsteking is. Bijvoorbeeld: rust helpt. Lees meer."},
	}
	runGenre(t, "health.condition", pos, neg)
}
