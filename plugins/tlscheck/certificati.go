package main

import (
	"crypto/sha1" //nolint:gosec // impronta del certificato, non un uso crittografico
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"time"

	"go-va-continous-scanner/plugincontract"
)

// ValutaCertificati analizza la catena presentata dal server e aggiunge al
// risultato e alla raccolta i controlli sul certificato. E' separata dagli
// handshake per poterla provare con certificati costruiti ad arte.
func ValutaCertificati(v verifica, catena []*x509.Certificate, res map[string]any, racc *raccolta) {
	if len(catena) == 0 {
		res["error"] = "il server non ha presentato alcun certificato"
		return
	}
	foglia := catena[0]
	tipo, bit := descriviChiave(foglia.PublicKey)
	giorni := int(math.Floor(foglia.NotAfter.Sub(v.Ora).Hours() / 24))
	res["subject"] = foglia.Subject.String()
	res["issuer"] = foglia.Issuer.String()
	res["sans"] = nomiAlternativi(foglia)
	res["serial"] = foglia.SerialNumber.Text(16)
	// Le impronte del certificato foglia: si confrontano con gli indicatori
	// x509 di MISP e OpenCTI (cti-ioc-match).
	h256 := sha256.Sum256(foglia.Raw)
	h1 := sha1.Sum(foglia.Raw) //nolint:gosec // vedi sopra
	res["fingerprint_sha256"] = hex.EncodeToString(h256[:])
	res["fingerprint_sha1"] = hex.EncodeToString(h1[:])
	res["not_before"] = foglia.NotBefore.UTC().Format(time.RFC3339)
	res["not_after"] = foglia.NotAfter.UTC().Format(time.RFC3339)
	res["days_left"] = giorni
	res["key_type"] = tipo
	res["key_bits"] = bit
	res["signature_algorithm"] = foglia.SignatureAlgorithm.String()

	riassunto := make([]map[string]any, 0, min(len(catena), maxCatena))
	for i, c := range catena {
		if i >= maxCatena {
			break
		}
		t, b := descriviChiave(c.PublicKey)
		riassunto = append(riassunto, map[string]any{
			"subject": c.Subject.String(), "issuer": c.Issuer.String(),
			"not_after": c.NotAfter.UTC().Format(time.RFC3339),
			"key":       fmt.Sprintf("%s %d", t, b), "signature_algorithm": c.SignatureAlgorithm.String(),
		})
	}
	res["chain"] = riassunto

	base := func(chiave string, sev plugincontract.Severity, titolo, dettaglio string, ev map[string]any) plugincontract.Finding {
		return plugincontract.Finding{
			Asset: v.Host, Kind: kindCertificato, Key: v.chiave(chiave), Severity: sev,
			Title: titolo, Detail: dettaglio, Port: v.Porta, Protocol: "tcp", Evidence: ev,
		}
	}

	// Scadenza.
	scaduto := v.Ora.After(foglia.NotAfter)
	evScadenza := map[string]any{"not_after": res["not_after"], "days_left": giorni, "subject": res["subject"]}
	switch {
	case scaduto:
		racc.esito("expiry", false, base("expiry", plugincontract.SeverityHigh,
			fmt.Sprintf("Certificato scaduto il %s", foglia.NotAfter.UTC().Format("2006-01-02")),
			"Il certificato e' scaduto: i client lo rifiutano. Rinnovarlo.", evScadenza), true)
	case giorni <= v.GiorniAvviso:
		racc.esito("expiry", false, base("expiry", plugincontract.SeverityMedium,
			fmt.Sprintf("Certificato in scadenza fra %d giorni", giorni),
			fmt.Sprintf("Il certificato scade il %s, entro la soglia di %d giorni. Rinnovarlo.",
				foglia.NotAfter.UTC().Format("2006-01-02"), v.GiorniAvviso), evScadenza), true)
	default:
		racc.esito("expiry", true, base("expiry", plugincontract.SeverityInfo,
			fmt.Sprintf("Certificato valido fino al %s (%d giorni)", foglia.NotAfter.UTC().Format("2006-01-02"), giorni),
			"", evScadenza), true)
	}

	// Catena. Il nome si verifica a parte, cosi' i due problemi restano
	// distinguibili.
	intermedi := x509.NewCertPool()
	for _, c := range catena[1:] {
		intermedi.AddCert(c)
	}
	_, errCatena := foglia.Verify(x509.VerifyOptions{
		Roots: v.Radici, Intermediates: intermedi, CurrentTime: v.Ora,
	})
	res["chain_valid"] = errCatena == nil
	if errCatena != nil {
		res["chain_error"] = errCatena.Error()
	}
	var invalido x509.CertificateInvalidError
	soloScadenza := errCatena != nil && scaduto && errors.As(errCatena, &invalido) && invalido.Reason == x509.Expired
	if !soloScadenza {
		// Un certificato scaduto fa fallire anche la catena: e' gia' coperto
		// dal finding expiry, e ripeterlo come catena non valida sarebbe rumore.
		titolo := "Catena del certificato valida"
		if errCatena != nil {
			titolo = "Catena del certificato non valida: " + tronca(errCatena.Error(), 200)
		}
		racc.esito("chain", errCatena == nil, base("chain", plugincontract.SeverityHigh, titolo,
			"La catena non si verifica contro le radici di sistema: certificato autofirmato, CA sconosciuta, "+
				"intermedio mancante o firma non accettata. I client la rifiutano.",
			map[string]any{"error": res["chain_error"], "issuer": res["issuer"]}), false)
	}

	// Nome.
	atteso := v.nomeAtteso()
	errNome := foglia.VerifyHostname(atteso)
	res["hostname_valid"] = errNome == nil
	if errNome != nil {
		res["hostname_error"] = errNome.Error()
	}
	sevNome := plugincontract.SeverityHigh
	dettaglioNome := "Il certificato non copre il nome con cui il servizio viene raggiunto: i client lo rifiutano."
	if eIP(atteso) && !v.SNIEsplicito {
		// Raggiunto per IP senza SNI: e' normale che il certificato porti solo
		// nomi. Si segnala, ma non e' detto che sia un problema.
		sevNome = plugincontract.SeverityLow
		dettaglioNome = "Il servizio e' stato raggiunto per IP e il certificato non copre l'IP. Indicare lo sni per verificare il nome corretto."
	}
	titoloNome := fmt.Sprintf("Il certificato copre %s", atteso)
	if errNome != nil {
		titoloNome = fmt.Sprintf("Il certificato non copre %s", atteso)
	}
	racc.esito("hostname", errNome == nil, base("hostname", sevNome, titoloNome, dettaglioNome,
		map[string]any{"expected": atteso, "sans": res["sans"]}), false)

	// Chiavi deboli e firme deboli: su tutti i certificati presentati tranne le
	// radici autofirmate, la cui firma non conta e che il client ha gia'.
	var deboli, firme []any
	sevFirma := plugincontract.SeverityMedium
	for i, c := range catena {
		if i > 0 && autofirmato(c) {
			continue
		}
		t, b := descriviChiave(c.PublicKey)
		if chiaveDebole(t, b) {
			deboli = append(deboli, map[string]any{"subject": c.Subject.String(), "key": fmt.Sprintf("%s %d", t, b)})
		}
		if debole, grave := firmaDebole(c.SignatureAlgorithm); debole {
			firme = append(firme, map[string]any{"subject": c.Subject.String(), "signature_algorithm": c.SignatureAlgorithm.String()})
			if grave {
				sevFirma = plugincontract.SeverityHigh
			}
		}
	}
	titoloChiave := fmt.Sprintf("Chiave del certificato adeguata (%s %d)", tipo, bit)
	if len(deboli) > 0 {
		titoloChiave = fmt.Sprintf("Chiave debole nella catena (%s)", deboli[0].(map[string]any)["key"])
	}
	racc.esito("weak-key", len(deboli) == 0, base("weak-key", plugincontract.SeverityHigh, titoloChiave,
		fmt.Sprintf("Chiavi RSA sotto %d bit o EC sotto %d bit, e le chiavi DSA, sono considerate fattorizzabili o deprecate. Rigenerare la chiave.", minBitRSA, minBitEC),
		map[string]any{"certificates": deboli}), false)

	titoloFirma := "Firme della catena adeguate"
	if len(firme) > 0 {
		titoloFirma = fmt.Sprintf("Firma debole nella catena (%s)", firme[0].(map[string]any)["signature_algorithm"])
	}
	racc.esito("weak-signature", len(firme) == 0, base("weak-signature", sevFirma, titoloFirma,
		"SHA-1 e MD5 non sono piu' resistenti alle collisioni: i browser rifiutano i certificati firmati cosi'. Riemettere il certificato con SHA-256 o superiore.",
		map[string]any{"certificates": firme}), false)
}
