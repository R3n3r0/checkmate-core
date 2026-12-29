package main

// Scelta deterministica del controllo quando il provider non è disponibile: dal
// tipo di finding, senza modello, con un testo generico di impatto e passi.

import (
	"strings"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/findingkit"
)

// offlineScelta sceglie il controllo in modo deterministico dal finding,
// senza modello, con un testo generico di impatto e passi.
func offlineScelta(f plugincontract.Finding) Scelta {
	s := Scelta{Controllo: scegliControlloOffline(f)}
	switch s.Controllo {
	case ctrlHeader:
		s.Header = f.Key // per i finding http-header la key è il nome dell'header
		s.Impatto = "Un header di sicurezza mancante o debole lascia il browser senza una protezione attesa."
		s.Passi = "GET dell'asset e lettura dell'header indicato: confermato se manca o è debole."
	case ctrlReflected:
		s.Impatto = "Un parametro rieccheggiato nel corpo può indicare un punto di iniezione da approfondire."
		s.Passi = "Invio di un marcatore benigno (nonce) in querystring e ricerca del marcatore nel corpo."
	case ctrlBanner:
		s.Impatto = "La versione o il banner esposti confermano il prodotto vulnerabile."
		s.Passi = "Una sola risposta (header Server o versione TLS) confrontata con la versione attesa."
	case ctrlX11:
		s.Impatto = "Un display X11 aperto senza autorizzazione espone schermo e input a chiunque sulla rete."
		s.Passi = "Connection setup X11 senza dati di autorizzazione: confermato se il server accetta."
	default:
		s.Impatto = "Verifica della raggiungibilità del servizio sull'asset."
		s.Passi = "Una sola connessione TCP, chiusa subito dopo l'apertura."
	}
	return s
}

// scegliControlloOffline deduce il controllo dal finding in modo deterministico.
func scegliControlloOffline(f plugincontract.Finding) string {
	pr := findingkit.Porta(f)
	k := strings.ToLower(f.Kind)
	kk := strings.ToLower(f.Key)
	switch {
	case strings.Contains(k, "x11") || strings.Contains(kk, "x11") || (pr >= 6000 && pr <= 6000+x11DisplayMassimo):
		return ctrlX11
	case f.Kind == "http-header":
		return ctrlHeader
	case strings.Contains(f.Asset, "://") || pr == 80 || pr == 443 || pr == 8080 || pr == 8443:
		return ctrlBanner
	default:
		return ctrlReachability
	}
}
