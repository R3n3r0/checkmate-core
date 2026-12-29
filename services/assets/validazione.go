package assets

import (
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/services/findings"
)

// hasControl dice se s contiene caratteri di controllo o di formato
// invisibili (bidi override, zero width), con l'eccezione di a capo e tab.
func hasControl(s string) bool {
	for _, r := range s {
		if r == '\n' || r == '\t' || r == '\r' {
			continue
		}
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return true
		}
	}
	return false
}

// Validate controlla la richiesta e la porta nella forma salvata: host
// normalizzato con findings.HostOf, owner su una riga, tag normalizzati e
// senza doppioni (nell'ordine dato), criticità ammessa o vuota.
func Validate(req dto.AssetRequest) (model.AssetMeta, error) {
	var m model.AssetMeta
	if !utf8.ValidString(req.Host) || !utf8.ValidString(req.Owner) || !utf8.ValidString(req.Notes) {
		return m, invalid("testo non UTF-8")
	}
	raw := strings.TrimSpace(req.Host)
	if raw == "" {
		return m, invalid("host obbligatorio")
	}
	if len(raw) > 2048 {
		return m, invalid("host troppo lungo")
	}
	m.Host = findings.HostOf(raw)
	if m.Host == "" {
		return m, invalid("%q non è un host (IP, rete CIDR, nome DNS o URL)", clip(raw, 80))
	}
	if len(m.Host) > MaxHostLength {
		return m, invalid("host troppo lungo (al massimo %d byte)", MaxHostLength)
	}

	// Tab e a capo nell'owner si riducono a uno spazio, come gli spazi in
	// più; gli altri caratteri di controllo no.
	if hasControl(req.Owner) {
		return m, invalid("owner non può contenere caratteri di controllo")
	}
	m.Owner = strings.Join(strings.Fields(req.Owner), " ")
	if m.Owner == findings.NoValue {
		return m, invalid("owner %q è riservato al filtro degli host senza proprietario", findings.NoValue)
	}
	if utf8.RuneCountInString(m.Owner) > MaxOwnerRunes {
		return m, invalid("owner troppo lungo (al massimo %d caratteri)", MaxOwnerRunes)
	}

	if len(req.Tags) > findings.MaxTags {
		return m, invalid("al massimo %d tag", findings.MaxTags)
	}
	tags := make([]string, 0, len(req.Tags))
	seen := map[string]bool{}
	for _, t := range req.Tags {
		n, ok := findings.NormalizeTag(t)
		if !ok {
			return m, invalid("tag %q non valido: lettere, cifre e . _ : / -, a partire da una lettera o una cifra, al massimo %d caratteri",
				clip(t, 60), findings.MaxTagLength)
		}
		if !seen[n] {
			seen[n] = true
			tags = append(tags, n)
		}
	}
	m.Tags = findings.JoinTags(tags)

	m.Criticality = strings.ToLower(strings.TrimSpace(req.Criticality))
	if m.CriticalityRank = model.CriticalityRankOf(m.Criticality); m.CriticalityRank < 0 {
		return m, invalid("criticality deve essere low, medium, high, critical o vuota")
	}

	if hasControl(req.Notes) {
		return m, invalid("le note non possono contenere caratteri di controllo")
	}
	m.Notes = strings.TrimSpace(req.Notes)
	if utf8.RuneCountInString(m.Notes) > MaxNotesRunes {
		return m, invalid("note troppo lunghe (al massimo %d caratteri)", MaxNotesRunes)
	}

	m.Status = strings.ToLower(strings.TrimSpace(req.Status))
	if m.Status != "" && !slices.Contains(model.AssetStatuses, m.Status) {
		return m, invalid("status deve essere confirmed, discovered, excluded o vuoto")
	}
	return m, nil
}

// clip accorcia s per un messaggio d'errore, senza spezzare un carattere.
func clip(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n]) + "…"
}
