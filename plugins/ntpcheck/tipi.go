package main

import (
	"math"
	"time"
)

// Orologio e' l'esito della query client.
type Orologio struct {
	Versione       int
	Stratum        int
	Leap           int
	RefID          string
	Kiss           string // codice kiss-o'-death con stratum 0
	Offset         time.Duration
	Ritardo        time.Duration
	RootDelay      float64 // secondi
	RootDispersion float64
	Precisione     int
}

// Controllo e' l'esito della READVAR.
type Controllo struct {
	Risposto  bool
	Errore    bool // il server ha risposto con il bit E: richiesta rifiutata
	Variabili map[string]string
	Conteggio int
}

// Monlist e' l'esito della MON_GETLIST.
type Monlist struct {
	Risposto  bool
	Abilitata bool
	CodiceErr int
	Voci      int
	Pacchetti int
	Byte      int
	Troncata  bool
}

// Risultato raccoglie i tre controlli.
type Risultato struct {
	Orologio  *Orologio
	Mode6     *Controllo
	Mode7     *Monlist
	Rifiutato bool
}

// Risposto: almeno una delle richieste ha avuto risposta.
func (r *Risultato) Risposto() bool {
	return r.Orologio != nil || (r.Mode6 != nil && r.Mode6.Risposto) || (r.Mode7 != nil && r.Mode7.Risposto)
}

func (r *Risultato) mappa(o opzioni) map[string]any {
	m := map[string]any{"host": o.Host, "port": o.Porta, "responded": r.Risposto(), "port_closed": r.Rifiutato}
	if c := r.Orologio; c != nil {
		om := map[string]any{
			"version": c.Versione, "stratum": c.Stratum, "leap": c.Leap,
			"offset_ms": ms(c.Offset), "delay_ms": ms(c.Ritardo),
			"root_delay_ms": math.Round(c.RootDelay*1e6) / 1000, "root_dispersion_ms": math.Round(c.RootDispersion*1e6) / 1000,
			"precision": c.Precisione,
		}
		if c.RefID != "" {
			om["refid"] = c.RefID
		}
		if c.Kiss != "" {
			om["kiss_code"] = c.Kiss
		}
		m["client"] = om
	}
	if c := r.Mode6; c != nil {
		m["mode6"] = map[string]any{"answered": c.Risposto, "error": c.Errore, "variables": c.Variabili, "count": c.Conteggio}
	}
	if c := r.Mode7; c != nil {
		mm := map[string]any{"answered": c.Risposto, "enabled": c.Abilitata, "packets": c.Pacchetti, "bytes": c.Byte, "entries": c.Voci, "truncated": c.Troncata}
		if c.Risposto {
			mm["error_code"] = c.CodiceErr
			mm["amplification"] = math.Round(float64(c.Byte)/lunghezzaMonlist*10) / 10
		}
		m["monlist"] = mm
	}
	return m
}
