package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"net/netip"
)

func dialoga(ctx context.Context, s *sessione, o opzioni, indirizzo string) (*Risultato, error) {
	ris := &Risultato{Size: -1}
	ok, err := saluta(s, o, ris)
	if err != nil || !ok {
		return ris, err
	}

	r, err := s.comando("VRFY " + nomeVRFY)
	if err != nil {
		return nil, fmt.Errorf("VRFY: %w", err)
	}
	ris.VRFY = &r

	attiva := s // la sessione su cui proseguire, nil se inservibile
	suTLS := false
	if ris.StartTLS {
		ris.TLS = &InfoTLS{}
		r, err := s.comando("STARTTLS")
		if err != nil {
			return nil, fmt.Errorf("STARTTLS: %w", err)
		}
		if r.Codice != 220 {
			ris.TLS.Errore = fmt.Sprintf("STARTTLS rifiutato (codice %d): %s", r.Codice, r.testo())
		} else {
			sni := ""
			if _, err := netip.ParseAddr(o.Host); err != nil {
				sni = o.Host
			}
			// La verifica del certificato e' compito di tls-check: qui si vuole
			// sapere cosa offre il server, anche con un certificato autofirmato.
			tc := tls.Client(s.conn, &tls.Config{ServerName: sni, InsecureSkipVerify: true, MinVersion: tls.VersionTLS10}) //nolint:gosec // solo osservazione
			if err := tc.HandshakeContext(ctx); err != nil {
				ris.TLS.Errore = "handshake TLS fallito: " + tronca(pulisci(err.Error()), maxTesto)
				attiva = nil
			} else {
				st := tc.ConnectionState()
				ris.TLS.Versione = tls.VersionName(st.Version)
				ris.TLS.Cipher = tls.CipherSuiteName(st.CipherSuite)
				if len(st.PeerCertificates) > 0 {
					c := st.PeerCertificates[0]
					ris.TLS.Scadenza = c.NotAfter.UTC()
					ris.TLS.Soggetto = tronca(pulisci(c.Subject.String()), maxTesto)
					ris.TLS.Emittente = tronca(pulisci(c.Issuer.String()), maxTesto)
				}
				attiva = nuovaSessione(tc)
				suTLS = true
				r, err := attiva.comando("EHLO " + o.Helo)
				if err != nil {
					return nil, fmt.Errorf("EHLO dopo STARTTLS: %w", err)
				}
				if r.Codice == 250 {
					ris.AuthDopoTLS = authDa(r.Righe)
				}
			}
		}
	}

	ris.Completo = true
	if o.TestRelay {
		if attiva == nil {
			// La sessione cifrata e' saltata: il test di relay si fa su una
			// connessione nuova, in chiaro.
			s2, chiudi, err := connetti(ctx, indirizzo)
			if err == nil {
				defer chiudi()
				if ok, err := saluta(s2, o, nil); err == nil && ok {
					attiva = s2
				}
			}
		}
		if attiva == nil {
			ris.Relay = &EsitoRelay{Motivo: "nessuna sessione disponibile per il test"}
		} else {
			ris.Relay = provaRelay(attiva, o)
			ris.Relay.SuTLS = suTLS && attiva != s
		}
		if !ris.Relay.Eseguito {
			ris.Completo = false
			ris.Nota = "test di relay non concluso: " + ris.Relay.Motivo
		}
	}
	if attiva != nil {
		attiva.comando("QUIT")
	}
	return ris, nil
}

// provaRelay manda MAIL FROM e RCPT TO, poi sempre RSET. Mai DATA.
func provaRelay(s *sessione, o opzioni) *EsitoRelay {
	e := &EsitoRelay{}
	defer s.comando("RSET")
	r, err := s.comando("MAIL FROM:<" + o.Da + ">")
	if err != nil {
		e.Motivo = "MAIL FROM senza risposta"
		return e
	}
	e.CodiceMail = r.Codice
	switch {
	case r.Codice >= 500:
		e.Eseguito, e.Motivo = true, "mittente rifiutato: "+r.testo()
		return e
	case r.Codice != 250:
		e.Motivo = fmt.Sprintf("MAIL FROM con risposta temporanea (codice %d)", r.Codice)
		return e
	}
	r, err = s.comando("RCPT TO:<" + o.A + ">")
	if err != nil {
		e.Motivo = "RCPT TO senza risposta"
		return e
	}
	e.CodiceRcpt, e.TestoRcpt = r.Codice, r.testo()
	switch {
	case r.Codice == 250 || r.Codice == 251:
		e.Eseguito, e.Aperto = true, true
	case r.Codice >= 500:
		e.Eseguito, e.Motivo = true, "destinatario esterno rifiutato"
	default:
		// 4xx: greylisting o limiti temporanei, non si puo' concludere.
		e.Motivo = fmt.Sprintf("RCPT TO con risposta temporanea (codice %d)", r.Codice)
	}
	return e
}
