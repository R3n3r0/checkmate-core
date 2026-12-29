package auth

import (
	"strings"
)

func identityFrom(issuer, subject string, claims map[string]any) Identity {
	str := func(k string) string {
		s, _ := claims[k].(string)
		return strings.TrimSpace(s)
	}
	id := Identity{Issuer: issuer, Subject: subject, Email: str("email")}
	switch v := claims["email_verified"].(type) {
	case bool:
		id.EmailVerified = v
	case string: // qualche IdP lo manda come stringa
		id.EmailVerified = v == "true"
	}
	for _, k := range []string{"name", "preferred_username", "email"} {
		if id.Name = str(k); id.Name != "" {
			break
		}
	}
	return id
}

// claimStrings legge un claim come lista di stringhe. Il nome si cerca prima
// così com'è (alcuni IdP usano URL come nome del claim, con i punti), poi come
// percorso annidato ("realm_access.roles"). Una stringa singola vale come
// lista di un elemento: con OIDC_ROLES_CLAIM=email o hd si assegnano i ruoli
// per utente o per dominio (Google non mette i gruppi nel token).
func claimStrings(claims map[string]any, name string) ([]string, bool) {
	v, ok := claims[name]
	if !ok {
		var cur any = claims
		for _, seg := range strings.Split(name, ".") {
			m, isMap := cur.(map[string]any)
			if !isMap {
				return nil, false
			}
			if cur, ok = m[seg]; !ok {
				return nil, false
			}
		}
		v = cur
	}
	switch t := v.(type) {
	case string:
		return []string{t}, true
	case []any:
		out := make([]string, 0, len(t))
		for _, e := range t {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		return out, true
	}
	return nil, false
}
