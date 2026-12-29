package main

import (
	"context"
	"errors"
	"net"
	"sort"
	"strings"
	"syscall"

	"go-va-continous-scanner/plugins/netguard"
)

// classifica interpreta un errore di connessione.
func classifica(err error) (string, string) {
	if errors.Is(err, netguard.ErrBloccato) {
		s := err.Error()
		if i := strings.Index(s, netguard.ErrBloccato.Error()); i >= 0 {
			s = s[i:]
		}
		return statoErrore, s
	}
	if errors.Is(err, syscall.ECONNREFUSED) || strings.Contains(strings.ToLower(err.Error()), "refused") {
		return statoChiuso, "connessione rifiutata"
	}
	var ne net.Error
	if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()) {
		return statoFiltrato, "nessuna risposta entro il timeout"
	}
	return statoErrore, tronca(netguard.SenzaURL(err).Error(), 200)
}

// esitoConnessione e' l'esito di una connessione fallita.
func esitoConnessione(err error) Esito {
	stato, nota := classifica(err)
	return Esito{Stato: stato, Nota: nota}
}

// esitoDialogo e' l'esito di un dialogo fallito dopo la connessione: la
// porta e' aperta, ma non parla il protocollo atteso.
func esitoDialogo(ctx context.Context, err error) Esito {
	var ne net.Error
	if ctx.Err() != nil || (errors.As(err, &ne) && ne.Timeout()) {
		return Esito{Stato: statoAltro, Nota: "porta aperta, nessuna risposta al protocollo entro il timeout"}
	}
	return Esito{Stato: statoAltro, Nota: "porta aperta, risposta non riconosciuta: " + tronca(err.Error(), 150)}
}

func tronca(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// nomi riduce una lista di nomi letti dal servizio a una forma sicura da
// riportare: al massimo maxNomi, troncati, ordinati.
func nomi(v []string) []string {
	out := make([]string, 0, min(len(v), maxNomi))
	for _, s := range v {
		if len(out) >= maxNomi {
			break
		}
		out = append(out, tronca(s, maxLungNome))
	}
	sort.Strings(out)
	return out
}
