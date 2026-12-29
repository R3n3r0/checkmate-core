package main

func titoloVersione(v string) string {
	switch v {
	case "ssl3":
		return "SSLv3"
	case "tls1.0":
		return "TLS 1.0"
	case "tls1.1":
		return "TLS 1.1"
	case "tls1.2":
		return "TLS 1.2"
	}
	return "TLS 1.3"
}

func dettaglioVersione(v uint16, servizio string) string {
	if v == verSSL3 {
		return "SSLv3 e' rotto (POODLE, RFC 7568): un attaccante sulla rete puo' decifrare parti della sessione. Disattivarlo."
	}
	d := "TLS 1.0 e 1.1 sono deprecati (RFC 8996) e non sono ammessi da PCI DSS: mancano le suite AEAD e restano esposti ad attacchi sul CBC. Lasciare solo TLS 1.2 e 1.3."
	if conStartTLS(servizio) {
		d += " Su un servizio con STARTTLS, un client che accetta il ripiego a una versione vecchia e' anche esposto al downgrade."
	}
	return d
}

func dettaglioSuite(motivo string) string {
	switch motivo {
	case "null":
		return "La suite non cifra: i dati viaggiano in chiaro dentro il TLS. Toglierla dalla configurazione."
	case "anon":
		return "La suite non autentica il server: chiunque sulla rete puo' fare man-in-the-middle. Toglierla dalla configurazione."
	case "export":
		return "Suite EXPORT a 40-56 bit, rotta da decenni (FREAK, Logjam). Toglierla dalla configurazione."
	case "rc4":
		return "RC4 e' vietato da RFC 7465: il cifrario ha distorsioni che permettono di recuperare parti del traffico. Toglierlo dalla configurazione."
	case "3des":
		return "3DES ha blocchi da 64 bit: dopo qualche decina di GB nella stessa sessione si recuperano dati (SWEET32, CVE-2016-2183). Toglierlo dalla configurazione."
	case "des", "legacy-cipher":
		return "Cifrario obsoleto con chiave o blocco troppo corti. Toglierlo dalla configurazione."
	case "no-forward-secrecy":
		return "Scambio di chiavi senza forward secrecy: chi ottiene in futuro la chiave privata del server decifra anche il traffico registrato oggi. Preferire le suite ECDHE."
	case "short-tag":
		return "CCM_8 ha un tag di autenticazione da 64 bit, sotto il livello raccomandato. Preferire GCM o ChaCha20-Poly1305."
	case "draft":
		return "Variante di ChaCha20 di una bozza precedente allo standard: indica una libreria TLS molto vecchia."
	}
	return "Suite debole."
}
