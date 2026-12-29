package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/miekg/dns"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/cloudranges"
	"go-va-continous-scanner/plugins/netguard"
)

// Stati di un controllo, riportati nel result.
const (
	statoOK            = "ok"
	statoNonReg        = regNonRegistrato
	statoScaduto       = regScaduto
	statoLame          = "lame"
	statoIrrisolvibile = "unresolvable"
	statoNonRisponde   = "unreachable"
	statoNXDomain      = "nxdomain"
	statoDangling      = "dangling"
	statoRaggiungibile = "reachable"
	statoFuoriCloud    = "not-cloud"
	statoNoto          = "known"
	statoSaltato       = "skipped"
)

// portaNS e' la porta dei nameserver autoritativi. I test la cambiano.
var portaNS = "53"

// sondaTCP prova una connessione TCP: ok=true se l'IP risponde (connessione
// stabilita o rifiutata). I test la sostituiscono.
var sondaTCP = func(ctx context.Context, ip netip.Addr, porta int, timeout time.Duration) (bool, error) {
	c, err := netguard.Dialer(timeout).DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), strconv.Itoa(porta)))
	if err == nil {
		c.Close()
		return true, nil
	}
	if errors.Is(err, netguard.ErrBloccato) {
		return false, err
	}
	if errors.Is(err, syscall.ECONNREFUSED) || strings.Contains(strings.ToLower(err.Error()), "refused") {
		return true, nil
	}
	return false, nil
}

// etichettatore da' le etichette cloud di un IP (un *cloudranges.Indice).
type etichettatore interface {
	Cerca(ip netip.Addr) []cloudranges.Etichetta
}

// riga e' un controllo eseguito, per il result e la tabella.
type riga struct {
	Host     string `json:"host"`
	Check    string `json:"check"`
	Target   string `json:"target"`
	State    string `json:"state"`
	Severity string `json:"severity"`
	Detail   string `json:"detail"`
}

// esitoNome e' il risultato di un nome.
type esitoNome struct {
	Host    string
	Righe   []riga
	Finding []plugincontract.Finding
	Errori  []string
}

func (e *esitoNome) riga(check, target, stato, nota string) {
	e.Righe = append(e.Righe, riga{Host: e.Host, Check: check, Target: target, State: stato, Detail: nota})
}

func (e *esitoNome) errore(check, target string, err error) {
	e.Errori = append(e.Errori, fmt.Sprintf("%s %s %s: %s", e.Host, check, target, err.Error()))
	e.riga(check, target, "error", err.Error())
}

func (e *esitoNome) finding(check, target, stato string, f plugincontract.Finding) {
	if !f.Normalize() {
		return
	}
	e.Finding = append(e.Finding, f)
	e.Righe = append(e.Righe, riga{Host: e.Host, Check: check, Target: target, State: stato, Severity: string(f.Severity), Detail: f.Title})
}

// controllore esegue i controlli di un run. Le cache valgono per il run:
// piu' nomi condividono gli stessi nameserver e domini di posta.
type controllore struct {
	resolver     string
	ricorsivo    interrogatore
	autoritativo interrogatore
	http         *http.Client
	timeoutQuery time.Duration
	controlli    map[string]bool
	porte        []int
	provider     map[string]bool
	cloud        etichettatore
	assetCloud   map[netip.Addr]bool
	reti         []netip.Prefix
	maxRDAP      int64
	rdapUsate    atomic.Int64

	muReg sync.Mutex
	reg   map[string]*voceReg
}

// chiedi manda una query ricorsiva al resolver.
func (c *controllore) chiedi(ctx context.Context, nome string, tipo uint16) (*dns.Msg, error) {
	return c.ricorsivo.Chiedi(ctx, c.resolver, nome, tipo, true)
}

// controlla esegue i controlli richiesti su un nome.
func (c *controllore) controlla(ctx context.Context, host string) esitoNome {
	e := esitoNome{Host: host}
	if c.controlli["ns"] {
		c.controllaNS(ctx, host, &e)
	}
	if c.controlli["mx"] && ctx.Err() == nil {
		c.controllaMX(ctx, host, &e)
	}
	if c.controlli["a"] && ctx.Err() == nil {
		c.controllaA(ctx, host, &e)
	}
	if err := ctx.Err(); err != nil && len(e.Errori) == 0 {
		e.errore("all", "", errors.New("tempo scaduto"))
	}
	return e
}
