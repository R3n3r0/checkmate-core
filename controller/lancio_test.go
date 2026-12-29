package controller

import (
	"reflect"
	"testing"

	"go-va-continous-scanner/middleware"
	"go-va-continous-scanner/services/identita"
)

// TestRichiedentiDelTokenAPI: un lancio con un token API risponde anche a
// nome di chi l'ha creato, letto da APIKey.CreatedBy nelle forme di
// attoreDi; le altre credenziali no.
func TestRichiedentiDelTokenAPI(t *testing.T) {
	chiave := identita.DiAPIKey(3, "ci")
	casi := map[string][]identita.Identita{
		"ada@example.com": {chiave, identita.DiPersona("ada@example.com", "ada@example.com")},
		"sub-senza-email": {chiave, identita.DiPersona("sub-senza-email", "sub-senza-email")},
		"token admin":     {chiave, identita.DiToken()},
		"api-key vecchia": {chiave, identita.DiAPIKey(0, "vecchia")},
		attoreLocale:      {chiave},
		"":                {chiave},
		"  \x01  ":        {chiave},
	}
	for creato, atteso := range casi {
		p := middleware.Principal{Auth: middleware.AuthAPIKey, Name: "ci", KeyID: 3, KeyCreatedBy: creato}
		if got := richiedentiDi(p); !reflect.DeepEqual(got, atteso) {
			t.Errorf("token creato da %q: %v, atteso %v", creato, got, atteso)
		}
	}
	// La persona dell'email riconosce chi ha creato il token anche se entra
	// con un subject diverso.
	if !identita.Fra(richiedentiDi(middleware.Principal{Auth: middleware.AuthAPIKey, KeyID: 3, KeyCreatedBy: "Ada@Example.com"}), identita.DiPersona("altro-sub", "ada@example.com")) {
		t.Error("chi ha creato il token non riconosciuto dall'email")
	}
	// Una sessione SSO con KeyCreatedBy (non succede) resta la sola persona.
	sso := middleware.Principal{Auth: middleware.AuthOIDC, Subject: "s", Email: "e@example.com", KeyCreatedBy: "x@example.com"}
	if got := richiedentiDi(sso); !reflect.DeepEqual(got, []identita.Identita{identita.DiPersona("s", "e@example.com")}) {
		t.Errorf("sessione SSO: %v", got)
	}
}
