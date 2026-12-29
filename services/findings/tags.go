package findings

import (
	"fmt"
	"regexp"
	"strings"

	"go-va-continous-scanner/model"
)

// Limiti dei tag.
const (
	MaxTags      = 20
	MaxTagLength = 50
)

// reTag è la forma di un tag, già in minuscolo: lettere, cifre e . _ : / -,
// a partire da una lettera o una cifra. Niente virgole né spazi: la colonna
// li usa come separatori.
var reTag = regexp.MustCompile(`^[a-z0-9][a-z0-9._:/-]*$`)

// NormalizeTag porta un tag nella forma salvata (minuscolo, senza spazi ai
// lati) e dice se è valido.
func NormalizeTag(t string) (string, bool) {
	t = strings.ToLower(strings.TrimSpace(t))
	return t, len(t) <= MaxTagLength && reTag.MatchString(t)
}

// JoinTags è la forma salvata di una lista di tag già normalizzati:
// ",dmz,pci,", vuota se non ce ne sono.
func JoinTags(tags []string) string {
	if len(tags) == 0 {
		return ""
	}
	return "," + strings.Join(tags, ",") + ","
}

// SplitTags è l'inverso di JoinTags; mai nil.
func SplitTags(s string) []string {
	out := []string{}
	for _, t := range strings.Split(s, ",") {
		if t != "" {
			out = append(out, t)
		}
	}
	return out
}

// TagPattern è il pattern LIKE ... ESCAPE '!' che trova un tag nella colonna.
func TagPattern(tag string) string {
	r := strings.NewReplacer("!", "!!", "%", "!%", "_", "!_")
	return "%," + r.Replace(tag) + ",%"
}

// parseAssetFilters legge tag, owner e criticality.
func parseAssetFilters(f *Filter, get func(string) string) error {
	if s := strings.TrimSpace(get("tag")); s != "" {
		t, ok := NormalizeTag(s)
		if !ok {
			return fmt.Errorf("%w: tag non valido (lettere, cifre e . _ : / -, al massimo %d caratteri)", ErrInvalidFilter, MaxTagLength)
		}
		f.Tag = t
	}
	f.Owner = strings.TrimSpace(get("owner"))
	switch c := strings.ToLower(strings.TrimSpace(get("criticality"))); c {
	case "":
	case NoValue:
		f.Criticality = NoValue
	default:
		if model.CriticalityRankOf(c) <= 0 {
			return fmt.Errorf("%w: criticality deve essere low, medium, high, critical o -", ErrInvalidFilter)
		}
		f.Criticality = c
	}
	return nil
}
