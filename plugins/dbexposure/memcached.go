package main

import (
	"bufio"
	"context"
	"io"
	"strconv"
	"strings"
)

// --- Memcached -----------------------------------------------------------

func sondaMemcached(ctx context.Context, host string, porta int) Esito {
	conn, chiudi, err := connetti(ctx, host, porta)
	if err != nil {
		return esitoConnessione(err)
	}
	defer chiudi()
	return DialogoMemcached(ctx, conn)
}

// DialogoMemcached manda "stats" (protocollo testuale) e ne legge versione e
// numero di elementi.
func DialogoMemcached(ctx context.Context, conn io.ReadWriter) Esito {
	r := bufio.NewReaderSize(conn, 4096)
	if _, err := io.WriteString(conn, "stats\r\n"); err != nil {
		return esitoDialogo(ctx, err)
	}
	riga, err := leggiRiga(r)
	if err != nil {
		return esitoDialogo(ctx, err)
	}
	if strings.HasPrefix(riga, "CLIENT_ERROR") || strings.HasPrefix(riga, "SERVER_ERROR") || riga == "ERROR" {
		if strings.Contains(strings.ToLower(riga), "auth") {
			return Esito{Stato: statoAuth, Nota: "stats rifiutato: " + tronca(riga, 80)}
		}
		return Esito{Stato: statoAltro, Nota: "porta aperta, risposta a stats non riconosciuta"}
	}
	if !strings.HasPrefix(riga, "STAT ") {
		return Esito{Stato: statoAltro, Nota: "porta aperta, risposta a stats non riconosciuta"}
	}
	e := Esito{Stato: statoEsposto, Nota: "stats accettato senza credenziali", Evidenza: map[string]any{}}
	for i := 0; i < maxRighe; i++ {
		campi := strings.Fields(riga)
		if len(campi) >= 3 && campi[0] == "STAT" {
			switch campi[1] {
			case "version":
				e.Versione = tronca(campi[2], 40)
			case "curr_items":
				if n, err := strconv.ParseInt(campi[2], 10, 64); err == nil {
					e.Evidenza["items"] = n
				}
			}
		}
		if riga, err = leggiRiga(r); err != nil || riga == "END" {
			break
		}
	}
	return e
}
