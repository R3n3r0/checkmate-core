package notifier

import (
	"context"
	"time"
)

// EsitoProva è la risposta di POST /api/settings/approvals-notify/test.
type EsitoProva struct {
	OK bool `json:"ok"`
	// Channel è il canale provato; Destination è la destinazione ridotta a
	// schema e host (o host:porta per l'email): mai un segreto.
	Channel     string `json:"channel"`
	Destination string `json:"destination"`
	LatencyMs   int64  `json:"latency_ms"`
	Error       string `json:"error,omitempty"`
}

// Prova invia un messaggio chiaramente marcato come di prova al canale
// indicato da cfg (già validata) e ritorna l'esito. Non consulta on_open né
// reminder: una prova la si chiede apposta.
func (n *Notifier) Prova(ctx context.Context, cfg Config) EsitoProva {
	inizio := time.Now()
	dest, err := n.consegna(ctx, cfg, snapshotProva(n.ora()), eventoProva)
	out := EsitoProva{Channel: cfg.Channel, Destination: dest, LatencyMs: time.Since(inizio).Milliseconds()}
	if err != nil {
		out.Error = err.Error()
		return out
	}
	out.OK = true
	return out
}

// snapshotProva è lo snapshot usato dalla prova: valori evidentemente finti,
// così un messaggio di prova non sembra una richiesta reale.
func snapshotProva(ora time.Time) Snapshot {
	return Snapshot{
		ID: 0, RunID: 0, WorkflowID: 0,
		Titolo: "Policy: prova di notifica (notifier)",
		Regola: "prova",
		Motivo: "Messaggio di prova inviato dalle impostazioni della console: nessuna richiesta reale è in attesa.",
		Scade:  ora.Add(72 * time.Hour),
	}
}
