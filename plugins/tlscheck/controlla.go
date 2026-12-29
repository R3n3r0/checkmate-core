package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/netguard"
)

// Controlla esegue gli handshake e valuta il risultato. Ritorna sempre un
// esito: un servizio irraggiungibile e' un risultato, non un guasto del nodo.
func Controlla(ctx context.Context, v verifica, timeout time.Duration) (map[string]any, *raccolta) {
	indirizzo := net.JoinHostPort(v.Host, strconv.Itoa(v.Porta))
	res := map[string]any{
		"host": v.Host, "port": v.Porta, "sni": v.SNI, "reachable": false,
	}
	racc := &raccolta{righe: []map[string]any{}, findings: []plugincontract.Finding{}}

	// Handshake principale: suite di default di Go ma versione minima 1.0,
	// cosi' anche un server fermo a TLS 1.0 consegna il certificato.
	st, err := stretta(ctx, indirizzo, v.SNI, timeout, tls.VersionTLS10, tls.VersionTLS13, nil)
	if err != nil {
		res["error"] = "handshake: " + pulisci(err)
		racc.righe = append(racc.righe, map[string]any{"check": "handshake", "ok": false, "severity": "", "detail": res["error"]})
		return res, racc
	}
	res["reachable"] = true
	res["tls_version"] = tls.VersionName(st.Version)
	res["cipher_suite"] = tls.CipherSuiteName(st.CipherSuite)
	racc.righe = append(racc.righe, map[string]any{
		"check": "handshake", "ok": true, "severity": "",
		"detail": fmt.Sprintf("%s, %s", res["tls_version"], res["cipher_suite"]),
	})

	ValutaCertificati(v, st.PeerCertificates, res, racc)

	// Sonde delle versioni legacy: un handshake per versione, con tutte le
	// suite che Go conosce per quella versione — anche quelle insicure, che
	// sono spesso le sole che un server vecchio offre.
	for _, legacy := range []struct {
		nome    string
		chiave  string
		version uint16
	}{
		{"TLS 1.0", "tls1.0", tls.VersionTLS10},
		{"TLS 1.1", "tls1.1", tls.VersionTLS11},
	} {
		_, err := stretta(ctx, indirizzo, v.SNI, timeout, legacy.version, legacy.version, suitePer(legacy.version))
		accettato := err == nil
		sonda := map[string]any{"accepted": accettato}
		if err != nil {
			sonda["detail"] = pulisci(err)
		}
		res[strings.ReplaceAll(legacy.chiave, ".", "")] = sonda
		racc.esito(legacy.chiave, !accettato, plugincontract.Finding{
			Asset: v.Host, Kind: kindProtocollo, Key: v.chiave(legacy.chiave),
			Severity: plugincontract.SeverityMedium,
			Title:    fmt.Sprintf("%s accettato", legacy.nome),
			Detail: fmt.Sprintf("Il server accetta %s, deprecato (RFC 8996) e vulnerabile ad attacchi come BEAST e POODLE. "+
				"Disabilitarlo e lasciare solo TLS 1.2 e 1.3.", legacy.nome),
			Port: v.Porta, Protocol: "tcp",
			Evidence:   map[string]any{"version": legacy.nome},
			References: []string{"https://www.rfc-editor.org/rfc/rfc8996"},
		}, false)
	}
	res["findings"] = len(racc.findings)
	return res, racc
}

// stretta esegue un handshake e ritorna lo stato della connessione.
//
// InsecureSkipVerify e' voluto: la verifica del certificato si fa dopo, a mano,
// per riportarne l'esito invece di interrompere l'handshake. Sulla connessione
// non viaggia nessun dato.
func stretta(ctx context.Context, indirizzo, sni string, timeout time.Duration, min, max uint16, suite []uint16) (tls.ConnectionState, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cfg := &tls.Config{
		ServerName:         sni,
		InsecureSkipVerify: true, //nolint:gosec // verifica eseguita a mano in ValutaCertificati
		MinVersion:         min,
		MaxVersion:         max,
		CipherSuites:       suite,
	}
	conn, err := netguard.Dialer(timeout).DialTLSContext(ctx, "tcp", indirizzo, cfg)
	if err != nil {
		return tls.ConnectionState{}, err
	}
	defer conn.Close()
	return conn.ConnectionState(), nil
}

// suitePer elenca tutte le suite che Go implementa per la versione data, sicure
// e insicure. Le suite di default escludono lo scambio di chiavi RSA e 3DES, e
// con esse molti server TLS 1.0 sembrerebbero non accettarlo.
func suitePer(versione uint16) []uint16 {
	var out []uint16
	for _, elenco := range [][]*tls.CipherSuite{tls.CipherSuites(), tls.InsecureCipherSuites()} {
		for _, s := range elenco {
			for _, v := range s.SupportedVersions {
				if v == versione {
					out = append(out, s.ID)
					break
				}
			}
		}
	}
	return out
}
