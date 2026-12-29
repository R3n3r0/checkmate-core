package findings

import (
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"
)

// testoValido dice se s è UTF-8 senza caratteri di controllo né di formato
// invisibili (bidi override, zero width); con righe ammette a capo e tab.
func testoValido(s string, righe bool) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if righe && (r == '\n' || r == '\t' || r == '\r') {
			continue
		}
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return false
		}
	}
	return true
}

// cambioTriage è una TriageRequest validata.
type cambioTriage struct {
	stato        *model.TriageState
	motivo       string
	scade        *time.Time
	assegnatario *string
}

// fineGiorno è l'ultimo secondo (UTC) del giorno di t.
func fineGiorno(t time.Time) time.Time {
	y, m, d := t.UTC().Date()
	return time.Date(y, m, d, 23, 59, 59, 0, time.UTC)
}

// parseScadenza legge la scadenza: una data, che vale fino alla fine di quel
// giorno (UTC) come le regole di finding-filter, o un istante RFC 3339.
func parseScadenza(s string) (time.Time, error) {
	s = strings.TrimSpace(s)
	if t, err := time.Parse("2006-01-02", s); err == nil {
		return fineGiorno(t), nil
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}, triageInvalid("expires_at deve essere una data (2006-01-02) o un istante RFC 3339")
	}
	return t.UTC(), nil
}

// leggiCambio valida la richiesta all'istante ora.
func leggiCambio(req dto.TriageRequest, ora time.Time) (cambioTriage, error) {
	var c cambioTriage
	if req.State == nil && req.Assignee == nil {
		return c, triageInvalid("indica state, assignee o entrambi")
	}
	if req.State == nil && (req.Reason != nil || req.ExpiresAt != nil) {
		return c, triageInvalid("reason ed expires_at valgono solo insieme a state")
	}
	if req.Assignee != nil {
		a := strings.TrimSpace(*req.Assignee)
		if !testoValido(a, false) {
			return c, triageInvalid("assignee contiene caratteri non ammessi")
		}
		if utf8.RuneCountInString(a) > MaxAssignee {
			return c, triageInvalid("assignee oltre %d caratteri", MaxAssignee)
		}
		c.assegnatario = &a
	}
	if req.State == nil {
		return c, nil
	}
	st := model.TriageState(strings.TrimSpace(*req.State))
	if !st.Valid() {
		return c, triageInvalid("state deve essere none, acknowledged, accepted_risk, false_positive o fixed_pending_verification")
	}
	c.stato = &st
	if req.Reason != nil {
		c.motivo = strings.TrimSpace(*req.Reason)
	}
	if !testoValido(c.motivo, true) {
		return c, triageInvalid("reason contiene caratteri non ammessi")
	}
	if utf8.RuneCountInString(c.motivo) > MaxTriageReason {
		return c, triageInvalid("reason oltre %d caratteri", MaxTriageReason)
	}
	if st.Suppressed() && c.motivo == "" {
		return c, triageInvalid("%s richiede un motivo (reason)", st)
	}
	if req.ExpiresAt != nil && strings.TrimSpace(*req.ExpiresAt) != "" {
		if st != model.TriageAcceptedRisk {
			return c, triageInvalid("expires_at vale solo per accepted_risk")
		}
		t, err := parseScadenza(*req.ExpiresAt)
		if err != nil {
			return c, err
		}
		if !t.After(ora) {
			return c, triageInvalid("expires_at deve essere nel futuro")
		}
		if t.After(fineGiorno(ora.AddDate(1, 0, 0))) {
			return c, triageInvalid("expires_at al massimo fra un anno: un rischio accettato va rivisto")
		}
		c.scade = &t
	}
	if st == model.TriageAcceptedRisk && c.scade == nil {
		return c, triageInvalid("accepted_risk richiede una scadenza (expires_at), al massimo fra un anno")
	}
	return c, nil
}

func stessoIstante(a, b *time.Time) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return a.Equal(*b)
}

// applica calcola la modifica di c su una riga. Ritorna nil, nil, nil se la
// riga è già così; ErrTriageConflict se lo stato chiesto vale solo per i
// finding aperti e il finding è risolto.
func applica(row *model.Finding, c cambioTriage, ora time.Time, attore string) (map[string]any, *model.FindingTriageEvent, error) {
	// Il confronto è con lo stato effettivo: un rischio accettato scaduto
	// che si riporta a none non è una modifica (ci pensa ScadiTriage).
	da := statoEffettivo(row.TriageState, row.TriageExpiresAt, ora)
	daMotivo, daScade := row.TriageReason, row.TriageExpiresAt
	if da == model.TriageNone {
		daMotivo, daScade = "", nil
	}
	a, motivo, scade, assegnatario := da, daMotivo, daScade, row.Assignee
	if c.stato != nil {
		a, motivo, scade = *c.stato, c.motivo, c.scade
		if row.Status == model.FindingResolved && (a == model.TriageAcknowledged || a == model.TriageFixedPending) {
			return nil, nil, fmt.Errorf("%w: il finding è risolto, %s vale solo per i finding aperti", ErrTriageConflict, a)
		}
	}
	if c.assegnatario != nil {
		assegnatario = *c.assegnatario
	}
	if a == da && motivo == daMotivo && stessoIstante(scade, daScade) && assegnatario == row.Assignee {
		return nil, nil, nil
	}
	updates := map[string]any{
		"triage_state": a, "triage_reason": motivo, "triage_expires_at": scade, "assignee": assegnatario,
		"triage_updated_at": ora, "triage_updated_by": attore,
	}
	ev := &model.FindingTriageEvent{
		FindingID: row.ID, WorkflowID: row.WorkflowID, FromState: da, ToState: a,
		FromAssignee: row.Assignee, ToAssignee: assegnatario, Reason: motivo, ExpiresAt: scade,
		Actor: attore, Cause: model.TriageCauseUser, CreatedAt: ora,
	}
	return updates, ev, nil
}
