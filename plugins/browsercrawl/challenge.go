package main

// Rilevamento del challenge (CAPTCHA/MFA) nell'HTML reso dal browser, e il
// finding «serve interazione umana» che ne consegue.
//
// Si RILEVA soltanto: non si tocca il challenge, non si risolve, non si legge
// alcun token. Le espressioni cercano i marcatori dei CAPTCHA piu' diffusi e i
// segni di una verifica a piu' fattori nella pagina.

import (
	"regexp"

	"go-va-continous-scanner/plugincontract"
)

// kindInterazioneUmana e' il kind (kebab-case) del finding che chiede
// l'intervento di una persona davanti a un CAPTCHA/MFA dal vivo.
const kindInterazioneUmana = "serve-interazione-umana"

// findingInterazioneUmana costruisce il finding «serve interazione umana» per
// una URL su cui si e' incontrato un CAPTCHA/MFA dal vivo. Non contiene alcun
// segreto: solo la URL (gia' pulita), il tipo di challenge e cosa serve.
func findingInterazioneUmana(asset, tipo, descr string) plugincontract.Finding {
	return plugincontract.Finding{
		Asset:    asset,
		Kind:     kindInterazioneUmana,
		Key:      tipo,
		Severity: plugincontract.SeverityInfo,
		Title:    "Serve l'intervento di una persona: " + descr,
		Detail: "Il crawl ha incontrato un CAPTCHA/MFA dal vivo su questa pagina. " +
			"Il plugin non lo risolve (nessun servizio di solving, OCR/ML o harvesting di token): " +
			"una persona del cliente deve risolvere il challenge e ri-consegnare una sessione autenticata " +
			"(cookie/storage state, legata all'host), poi il run riprende da qui.",
		Evidence: map[string]any{"challenge": tipo, "needs": "handoff-umano"},
	}
}

type marcatoreChallenge struct {
	re    *regexp.Regexp
	tipo  string
	descr string
}

// marcatoriForti sono i riferimenti ai widget CAPTCHA dei vendor noti (script,
// domini, classi dedicate): hanno un tasso di falsi positivi bassissimo, quindi
// una loro presenza è un CAPTCHA reale e pota il ramo di crawl.
var marcatoriForti = []marcatoreChallenge{
	{regexp.MustCompile(`(?i)(?:www\.)?google\.com/recaptcha|grecaptcha|g-recaptcha|recaptcha/(?:api|enterprise)`), "captcha-recaptcha", "CAPTCHA reCAPTCHA"},
	{regexp.MustCompile(`(?i)hcaptcha\.com|\bh-captcha\b|hcaptcha`), "captcha-hcaptcha", "CAPTCHA hCaptcha"},
	{regexp.MustCompile(`(?i)challenges\.cloudflare\.com/turnstile|cf-turnstile`), "captcha-turnstile", "CAPTCHA Cloudflare Turnstile"},
	{regexp.MustCompile(`(?i)arkoselabs|funcaptcha`), "captcha-arkose", "CAPTCHA Arkose/FunCaptcha"},
}

// marcatoriDeboli sono parole generiche (captcha/otp/mfa/verification code):
// compaiono anche in testo informativo o di marketing, quindi contano SOLO se
// la pagina ha davvero un contesto di autenticazione (contestoAuth), e anche
// allora non potano il ramo — segnalano soltanto.
var marcatoriDeboli = []marcatoreChallenge{
	{regexp.MustCompile(`(?i)\bcaptcha\b|turnstile`), "captcha", "un CAPTCHA"},
	{regexp.MustCompile(`(?i)one-time\s*code|one[-_ ]?time\s*password|\botp\b|two[-_ ]?factor|two[-_ ]?step|multi[-_ ]?factor|\bmfa\b|\b2fa\b|authenticator\s*(?:app|code)|verification\s*code`), "mfa", "un codice MFA/OTP"},
}

// reInputAuth riconosce un campo di input tipico di login/verifica: password,
// one-time-code, o un nome/autocomplete da OTP. È il "contesto di
// autenticazione" che distingue una vera pagina di challenge da una che cita
// quelle parole nel testo.
var reInputAuth = regexp.MustCompile(`(?i)<input[^>]*\b(?:type\s*=\s*["']?password|autocomplete\s*=\s*["']?(?:current-password|one-time-code)|name\s*=\s*["']?(?:otp|totp|mfa|code|token|captcha))`)

// contestoAuth dice se l'HTML contiene un campo di input di autenticazione:
// senza, i marcatori deboli sono quasi certamente testo e vanno ignorati.
func contestoAuth(html []byte) bool { return reInputAuth.Match(html) }

// rilevaChallenge cerca nell'HTML i marcatori di un CAPTCHA o di una verifica a
// piu' fattori, senza toccare il challenge né leggerne alcun token. Ritorna il
// tipo, la descrizione, se è "forte" (un widget di vendor: CAPTCHA reale, da
// potare) e se è stato trovato. I marcatori forti hanno la precedenza; i deboli
// (parole generiche) contano solo con un contesto di autenticazione in pagina
// (contestoAuth) e tornano forte=false (si segnala ma non si pota il ramo).
func rilevaChallenge(html []byte) (tipo, descr string, forte, trovato bool) {
	if len(html) == 0 {
		return "", "", false, false
	}
	if len(html) > maxCorpoPagina {
		html = html[:maxCorpoPagina]
	}
	for _, m := range marcatoriForti {
		if m.re.Match(html) {
			return m.tipo, m.descr, true, true
		}
	}
	if !contestoAuth(html) {
		return "", "", false, false
	}
	for _, m := range marcatoriDeboli {
		if m.re.Match(html) {
			return m.tipo, m.descr, false, true
		}
	}
	return "", "", false, false
}
