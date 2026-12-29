package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"

	"go-va-continous-scanner/plugins/consegna"
)

// dedupAllarme e' la dedup_key di un allarme: la sua impronta, o un hash di
// titolo e sommario quando l'impronta manca.
func dedupAllarme(a allarme) string {
	if k := consegna.Pulisci(a.Impronta); k != "" {
		return consegna.Tronca(k, maxDedupKeyPD)
	}
	h := sha256.Sum256([]byte(a.Titolo + "\x00" + a.Sommario))
	return "checkmate-" + hex.EncodeToString(h[:16])
}

// dettagliLimitati riduce un valore qualunque a qualcosa che sta nel
// payload: oltre maxDettagliPD si manda un estratto testuale.
func dettagliLimitati(v any) any {
	b, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	if len(b) <= maxDettagliPD {
		return v
	}
	return consegna.Tronca(string(b), maxDettagliPD/2) // rune, non byte: margine
}

func eventoDaAllarme(a allarme) eventoPD {
	sommario := consegna.Pulisci(a.Titolo)
	if s := consegna.Pulisci(a.Sommario); s != "" && s != sommario {
		sommario += ": " + s
	}
	dettagli := map[string]any{"title": a.Titolo, "severity": a.Severita}
	if a.Impronta != "" {
		dettagli["fingerprint"] = a.Impronta
	}
	if a.Dettagli != nil {
		dettagli["details"] = dettagliLimitati(a.Dettagli)
	}
	return eventoPD{
		Azione:   azioneTriggerPD,
		DedupKey: dedupAllarme(a),
		Payload: &payloadPD{
			Summary:  consegna.Tronca(sommario, maxSommarioPD),
			Source:   sorgenteDefault,
			Severity: gravitaPD(a.Severita),
			Class:    "alert",
			Details:  dettagli,
		},
	}
}
