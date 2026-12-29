package main

import (
	"bufio"
	"context"
	"io"
	"strconv"
	"strings"
)

// --- Redis ---------------------------------------------------------------

func sondaRedis(ctx context.Context, host string, porta int) Esito {
	conn, chiudi, err := connetti(ctx, host, porta)
	if err != nil {
		return esitoConnessione(err)
	}
	defer chiudi()
	return DialogoRedis(ctx, conn)
}

// DialogoRedis manda PING e, se Redis risponde senza chiedere credenziali,
// INFO server per la versione. Sono entrambi comandi di sola lettura.
func DialogoRedis(ctx context.Context, conn io.ReadWriter) Esito {
	r := bufio.NewReaderSize(conn, 4096)
	if _, err := io.WriteString(conn, "*1\r\n$4\r\nPING\r\n"); err != nil {
		return esitoDialogo(ctx, err)
	}
	riga, err := leggiRiga(r)
	if err != nil {
		return esitoDialogo(ctx, err)
	}
	switch {
	case riga == "+PONG":
	case strings.HasPrefix(riga, "-NOAUTH"), strings.HasPrefix(riga, "-WRONGPASS"):
		return Esito{Stato: statoAuth, Nota: "PING rifiutato: " + tronca(strings.TrimPrefix(riga, "-"), 80)}
	case strings.HasPrefix(riga, "-DENIED"):
		return Esito{Stato: statoAuth, Nota: "Redis in protected mode: rifiuta i client remoti finche' non ha una password"}
	default:
		return Esito{Stato: statoAltro, Nota: "porta aperta, risposta a PING non riconosciuta"}
	}

	e := Esito{Stato: statoEsposto, Nota: "PING accettato senza credenziali", Evidenza: map[string]any{}}
	if _, err := io.WriteString(conn, "*2\r\n$4\r\nINFO\r\n$6\r\nserver\r\n"); err != nil {
		return e
	}
	testa, err := leggiRiga(r)
	if err != nil || !strings.HasPrefix(testa, "$") {
		// INFO rinominato o negato dagli ACL: PING basta a dire che l'utente
		// di default non ha password.
		return e
	}
	n, err := strconv.Atoi(testa[1:])
	if err != nil || n < 0 {
		return e
	}
	corpo := make([]byte, min(n, maxInfo))
	if _, err := io.ReadFull(r, corpo); err != nil {
		return e
	}
	e.Nota = "PING e INFO accettati senza credenziali"
	for _, l := range strings.Split(string(corpo), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(l), ":")
		if !ok {
			continue
		}
		switch k {
		case "redis_version":
			e.Versione = tronca(v, 40)
		case "redis_mode":
			e.Evidenza["mode"] = tronca(v, 40)
		case "os":
			e.Evidenza["os"] = tronca(v, 80)
		}
	}
	return e
}
