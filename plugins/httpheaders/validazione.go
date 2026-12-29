package main

import (
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/netguard"
)

var maxAge = regexp.MustCompile(`(?i)(?:^|;)\s*max-age\s*=\s*"?(\d+)"?\s*(?:;|$)`)

func valutaHSTS(v string, racc *raccolta, nuovo costruttore) {
	const chiave = "strict-transport-security"
	if strings.TrimSpace(v) == "" {
		racc.problema(nuovo(chiave, plugincontract.SeverityMedium, "Strict-Transport-Security assente",
			"Senza HSTS un attaccante in rete puo' riportare il browser su http (SSL stripping). Impostare Strict-Transport-Security: max-age=31536000; includeSubDomains.", nil))
		return
	}
	ev := map[string]any{"value": tronca(v, maxValore)}
	m := maxAge.FindStringSubmatch(v)
	if m == nil {
		racc.problema(nuovo(chiave, plugincontract.SeverityLow, "Strict-Transport-Security senza max-age valido",
			"L'header c'e' ma senza un max-age interpretabile il browser lo ignora.", ev))
		return
	}
	secondi, err := strconv.ParseInt(m[1], 10, 64)
	if err != nil {
		secondi = 1<<63 - 1 // overflow: un numero enorme, quindi abbastanza lungo
	}
	ev["max_age"] = secondi
	if secondi < seiMesi {
		racc.problema(nuovo(chiave, plugincontract.SeverityLow,
			fmt.Sprintf("Strict-Transport-Security con max-age breve (%d giorni)", secondi/86400),
			"Un max-age sotto i 6 mesi lascia scoperto il browser che non visita il sito da piu' tempo. Usare almeno 15552000, meglio 31536000.", ev))
		return
	}
	racc.ok(chiave, fmt.Sprintf("max-age=%d", secondi))
}

func valutaReferrer(v string, racc *raccolta, nuovo costruttore) {
	const chiave = "referrer-policy"
	if strings.TrimSpace(v) == "" {
		racc.problema(nuovo(chiave, plugincontract.SeverityInfo, "Referrer-Policy assente",
			"I browser recenti applicano strict-origin-when-cross-origin, i vecchi inviano la URL intera ai siti terzi. Impostare Referrer-Policy: strict-origin-when-cross-origin.", nil))
		return
	}
	// L'header puo' elencare piu' valori: vale l'ultimo che il browser conosce.
	parti := strings.Split(v, ",")
	ultimo := strings.ToLower(strings.TrimSpace(parti[len(parti)-1]))
	if ultimo == "unsafe-url" || ultimo == "no-referrer-when-downgrade" {
		racc.problema(nuovo(chiave, plugincontract.SeverityLow, "Referrer-Policy permissiva ("+ultimo+")",
			"Con questa policy la URL completa, query compresa, arriva ai siti terzi.", map[string]any{"value": tronca(v, maxValore)}))
		return
	}
	racc.ok(chiave, ultimo)
}

func valutaCookie(cookie []*http.Cookie, https bool, racc *raccolta, nuovo costruttore) {
	for i, c := range cookie {
		if i >= maxCookie {
			break
		}
		nome := tronca(c.Name, 64)
		chiave := "set-cookie:" + nome
		var mancanti []string
		sev := plugincontract.SeverityLow
		if https && !c.Secure {
			mancanti = append(mancanti, "Secure")
			sev = plugincontract.SeverityMedium
		}
		if !c.HttpOnly {
			mancanti = append(mancanti, "HttpOnly")
		}
		switch {
		// Il valore zero e' "attributo assente"; SameSiteDefaultMode e' un
		// SameSite senza valore. Per il browser sono la stessa cosa.
		case c.SameSite == 0 || c.SameSite == http.SameSiteDefaultMode:
			mancanti = append(mancanti, "SameSite")
		case c.SameSite == http.SameSiteNoneMode && !c.Secure:
			mancanti = append(mancanti, "Secure (richiesto da SameSite=None)")
			sev = plugincontract.SeverityMedium
		}
		if len(mancanti) == 0 {
			racc.ok(chiave, "Secure, HttpOnly, SameSite")
			continue
		}
		racc.problema(nuovo(chiave, sev,
			fmt.Sprintf("Cookie %s senza %s", nome, strings.Join(mancanti, ", ")),
			"Secure impedisce l'invio in chiaro, HttpOnly la lettura da JavaScript (furto via XSS), SameSite l'invio nelle richieste cross-site (CSRF). HttpOnly puo' mancare di proposito su un cookie letto dalla pagina.",
			map[string]any{"cookie": nome, "missing": mancanti}))
	}
}

// versione riconosce un numero di versione: "nginx/1.24.0", "PHP/8.1", "Apache 2.4".
var versione = regexp.MustCompile(`\d+\.\d+|/\s*\d+`)

func valutaVersioni(h http.Header, racc *raccolta, nuovo costruttore) {
	for _, nome := range []string{"Server", "X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version"} {
		v := strings.TrimSpace(h.Get(nome))
		chiave := strings.ToLower(nome)
		if v == "" {
			continue
		}
		// X-AspNet-Version e X-AspNetMvc-Version sono sempre e solo una versione.
		if !versione.MatchString(v) && !strings.HasPrefix(chiave, "x-aspnet") {
			racc.ok(chiave, "nessuna versione rivelata")
			continue
		}
		racc.problema(nuovo(chiave, plugincontract.SeverityLow, fmt.Sprintf("%s rivela la versione: %s", nome, tronca(v, 100)),
			"La versione esatta del software aiuta a scegliere gli exploit. Configurare il server perche' non la riporti.",
			map[string]any{"value": tronca(v, maxValore)}))
	}
}

// pulisci toglie la URL dagli errori e accorcia i blocchi di netguard.
func pulisci(err error) string {
	err = netguard.SenzaURL(err)
	s := err.Error()
	if errors.Is(err, netguard.ErrBloccato) {
		if i := strings.Index(s, netguard.ErrBloccato.Error()); i >= 0 {
			return s[i:]
		}
	}
	return tronca(s, 300)
}

func tronca(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
