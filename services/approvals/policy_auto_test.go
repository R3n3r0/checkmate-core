package approvals

import (
	"context"
	"errors"
	"testing"

	"go-va-continous-scanner/model"
	"go-va-continous-scanner/services/identita"
	"go-va-continous-scanner/services/policy"
	"go-va-continous-scanner/services/runctx"
)

// TestAutoApprovazione: chi ha lanciato il run non decide la richiesta della
// policy: una persona riconosciuta dal subject o dall'email (anche se l'IdP
// ne manda solo uno dei due, o l'email in un'altra grafia), un token API
// dal suo ID (non dal nome), un token statico da qualunque token statico;
// chi ha creato il trigger che ha lanciato il run nemmeno. Un trigger senza
// autore (richiedente ignoto) o un lancio senza credenziali lo decide
// chiunque abbia il ruolo; un lancio salvato prima delle identità si
// riconosce dal soggetto. Il gate non cambia.
func TestAutoApprovazione(t *testing.T) {
	s := NuovoServizio(NewStore(dbPolicy(t)), nil)
	var nodo uint
	apriCon := func(l runctx.Lancio) *model.Approval {
		nodo++
		r := runctx.Nuovo(1, 1, nil)
		r.Lancio = l
		es, _ := s.ChiediPerPolicy(context.Background(), RichiestaPolicy{Run: r, NodoID: nodo, Impronta: "h"})
		a, _ := s.Store.Get(es.ID)
		return a
	}
	apri := func(tipo, nome string, chi ...identita.Identita) *model.Approval {
		return apriCon(runctx.Lancio{Soggetto: policy.Soggetto{Tipo: tipo, Nome: nome}, Richiedenti: chi})
	}
	op := func(i identita.Identita) Decisore {
		return Decisore{Ruolo: model.RoleOperator, Nome: "x", Identita: i}
	}
	anna := identita.DiPersona("sub-anna", "anna@example.com")
	persona := apri(policy.SoggettoPersona, "anna@example.com", anna)
	// L'IdP non ha mandato l'email al lancio.
	soloSub := apri(policy.SoggettoPersona, "sub-anna", identita.DiPersona("sub-anna", ""))
	apikey := apri(policy.SoggettoAPIKey, "ci", identita.DiAPIKey(4, "ci"))
	token := apri(policy.SoggettoToken, "", identita.DiToken())
	trigger := apri(policy.SoggettoTrigger, "trigger 7", anna)
	triggerVecchio := apri(policy.SoggettoTrigger, "trigger 8", identita.Identita{Tipo: identita.Ignoto})
	// Un lancio salvato prima delle identità: dal soggetto.
	vecchioPersona := apri(policy.SoggettoPersona, "anna@example.com")
	vecchioTrigger := apri(policy.SoggettoTrigger, "trigger 9")
	nessuno := apri("", "")
	if persona.RequestedBy != "persona:sub=sub-anna;email=anna@example.com" || apikey.RequestedBy != "apikey:id=4;nome=ci" ||
		token.RequestedBy != "token" || triggerVecchio.RequestedBy != "ignoto" || vecchioTrigger.RequestedBy != "ignoto" ||
		nessuno.RequestedBy != "" || vecchioPersona.RequestedBy != "persona:sub=anna@example.com;email=anna@example.com" {
		t.Fatalf("RequestedBy: %q %q %q %q %q %q %q", persona.RequestedBy, apikey.RequestedBy, token.RequestedBy,
			triggerVecchio.RequestedBy, vecchioTrigger.RequestedBy, nessuno.RequestedBy, vecchioPersona.RequestedBy)
	}
	casi := []struct {
		a    *model.Approval
		d    identita.Identita
		puoi bool
	}{
		{persona, identita.DiPersona("sub-anna", "anna@example.com"), false},
		// Stessa persona senza email, o con l'email in un'altra grafia e
		// un subject che l'IdP non manda uguale.
		{persona, identita.DiPersona("sub-anna", ""), false},
		{persona, identita.DiPersona("", "ANNA@example.com"), false},
		{persona, identita.DiPersona("altro-sub", "anna@example.com"), false},
		{persona, identita.DiPersona("sub-bea", "bea@example.com"), true},
		{persona, identita.DiAPIKey(4, "ci"), true},
		{soloSub, identita.DiPersona("sub-anna", "anna@example.com"), false},
		{soloSub, identita.DiPersona("sub-bea", "sub-anna"), true},
		// Il token API dall'ID: un'altra chiave con lo stesso nome decide,
		// la stessa chiave rinominata no.
		{apikey, identita.DiAPIKey(4, "ci"), false},
		{apikey, identita.DiAPIKey(4, "ci-nuovo"), false},
		{apikey, identita.DiAPIKey(5, "ci"), true},
		{apikey, identita.DiPersona("sub-anna", "anna@example.com"), true},
		{token, identita.DiToken(), false},
		{token, identita.DiPersona("sub-anna", "anna@example.com"), true},
		// Chi ha creato il trigger non decide; un altro sì.
		{trigger, identita.DiPersona("sub-anna", ""), false},
		{trigger, identita.DiPersona("sub-bea", "bea@example.com"), true},
		{trigger, identita.DiToken(), true},
		{triggerVecchio, identita.DiPersona("sub-anna", "anna@example.com"), true},
		{triggerVecchio, identita.DiToken(), true},
		{vecchioPersona, identita.DiPersona("sub-anna", "Anna@Example.com"), false},
		{vecchioPersona, identita.DiPersona("sub-bea", "bea@example.com"), true},
		{vecchioTrigger, identita.DiToken(), true},
		{nessuno, identita.Identita{}, true},
	}
	for i, c := range casi {
		err := s.PuoDecidere(c.a, op(c.d))
		if (err == nil) != c.puoi {
			t.Errorf("caso %d (%s da %s): %v", i, c.a.RequestedBy, c.d, err)
		}
		var de *DecisioneError
		if err != nil && (!errors.As(err, &de) || !de.Vietata) {
			t.Errorf("caso %d: errore non 403: %v", i, err)
		}
	}
	if _, err := s.Decidi(persona.ID, "reject", op(identita.DiPersona("sub-anna", "")), ""); err == nil {
		t.Fatal("chi ha lanciato rifiuta la sua richiesta")
	}
	if _, err := s.Decidi(persona.ID, "approve", op(identita.DiPersona("sub-bea", "bea@example.com")), ""); err != nil {
		t.Fatal(err)
	}
}
