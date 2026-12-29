package main

import (
	"crypto/x509"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/netguard"
)

// Bersaglio ricava host e porta da cio' che ha scritto l'utente: un host nudo,
// host:porta, [IPv6]:porta o una URL. La porta della configurazione, se c'e',
// vince su quella della URL.
//
// Gli errori non riportano mai una URL: puo' contenere credenziali o token.
func Bersaglio(grezzo string, portaCfg int) (string, int, error) {
	grezzo = strings.TrimSpace(grezzo)
	host, portaStr := grezzo, ""
	if strings.Contains(grezzo, "://") {
		u, err := url.Parse(grezzo)
		if err != nil || u.Hostname() == "" {
			return "", 0, fmt.Errorf("URL non valida: %s", netguard.Oscura(grezzo))
		}
		host, portaStr = u.Hostname(), u.Port()
	} else if h, p, err := net.SplitHostPort(grezzo); err == nil {
		host, portaStr = h, p
	} else {
		host = strings.TrimSuffix(strings.TrimPrefix(grezzo, "["), "]")
	}

	porta := portaDefault
	if portaStr != "" {
		n, err := strconv.Atoi(portaStr)
		if err != nil || n < 1 || n > 65535 {
			return "", 0, fmt.Errorf("porta non valida nel bersaglio")
		}
		porta = n
	}
	if portaCfg > 0 {
		porta = portaCfg
	}

	if !eIP(host) && (len(host) > maxLunghezzaNome || !nomeValido.MatchString(host)) {
		if strings.Contains(grezzo, "://") {
			return "", 0, fmt.Errorf("host non valido nella URL %s", netguard.Oscura(grezzo))
		}
		return "", 0, fmt.Errorf("host non valido: %q — ammessi hostname, IP o URL", tronca(grezzo, 80))
	}
	return host, porta, nil
}

func eIP(h string) bool {
	_, err := netip.ParseAddr(h)
	return err == nil
}

// verifica raccoglie i parametri di un controllo.
type verifica struct {
	Host  string
	Porta int
	// SNI e' il nome presentato al server e verificato sul certificato. Vuoto
	// quando il bersaglio e' un IP e nessun SNI e' stato indicato: allora il
	// certificato si confronta con l'IP.
	SNI          string
	SNIEsplicito bool
	GiorniAvviso int
	Ora          time.Time
	Radici       *x509.CertPool
}

// nomeAtteso e' il nome che il certificato deve coprire.
func (v verifica) nomeAtteso() string {
	if v.SNI != "" {
		return v.SNI
	}
	return v.Host
}

// chiave rende stabile e univoca la chiave di un finding: sulla porta 443 e'
// il nome del controllo ("expiry"), sulle altre porte ne porta il numero
// ("expiry:8443"), cosi' due servizi TLS dello stesso host non si confondono.
func (v verifica) chiave(nome string) string {
	if v.Porta == portaDefault {
		return nome
	}
	return nome + ":" + strconv.Itoa(v.Porta)
}

// raccolta accumula le righe della tabella (tutti i controlli, anche quelli
// superati) e i finding (solo cio' che va ricordato).
type raccolta struct {
	righe    []map[string]any
	findings []plugincontract.Finding
}

// esito registra un controllo. Il finding viene emesso se il controllo non e'
// superato, o se sempre e' vero (la scadenza si emette comunque, in info: e'
// cio' che permette di accorgersi di un rinnovo).
func (r *raccolta) esito(check string, ok bool, f plugincontract.Finding, sempre bool) {
	sev := string(f.Severity)
	if ok && !sempre {
		sev = ""
	}
	r.righe = append(r.righe, map[string]any{"check": check, "ok": ok, "severity": sev, "detail": f.Title})
	if !ok || sempre {
		r.findings = append(r.findings, f)
	}
}
