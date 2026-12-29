// Package identita è chi lancia un run o decide una richiesta di
// approvazione, nella forma con cui si confrontano: una richiesta aperta
// dalla policy (services/approvals) non la decide chi ha lanciato il run, né
// chi ha creato il trigger che l'ha lanciato (docs/DESIGN-POLICY.md §6 passo
// 7). Sta in un package a sé perché la usano i controller (dal Principal),
// lo scheduler (dal trigger), il contesto del run (services/runctx) e il
// servizio delle approvazioni.
//
// Una persona si riconosce dal subject o dall'email dell'IdP, e basta uno
// dei due: se l'IdP manda l'email una volta e un'altra no, o se l'email
// cambia, il subject resta lo stesso. Un token API si riconosce dall'ID della
// chiave (il nome lo può ripetere un'altra chiave); API_TOKEN e ADMIN_TOKEN
// non hanno nome, quindi un token statico è uguale a qualunque altro.
package identita

import "strings"

// I tipi di Identita.
const (
	Persona = "persona"
	APIKey  = "apikey"
	Token   = "token"
	// Ignoto è chi ha lanciato un run da un trigger creato prima che i
	// trigger salvassero chi li crea (model.Trigger.CreatedBy): non si sa
	// chi escludere, e la richiesta la decide chiunque abbia il ruolo.
	Ignoto = "ignoto"
)

// Lunghezze massime dei campi, in byte: oltre si tronca, allo stesso modo per chi
// lancia e per chi decide, così il confronto resta coerente e la forma
// salvata sta nelle colonne (MaxCodifica).
const (
	maxSub   = 255
	maxEmail = 320
	maxNome  = 100
)

// MaxCodifica è la lunghezza massima di Codifica: le colonne che la salvano
// (model.Approval.RequestedBy, model.Trigger.CreatedBy) sono di questa
// misura. Un'identità codificata ne occupa al più 1750 byte (ogni byte di un
// campo diventa al più tre).
const MaxCodifica = 2000

// Identita è una persona, un token API, un token statico o un lanciatore
// ignoto. La zero value è nessuno (lancio senza credenziali).
type Identita struct {
	Tipo string
	// Sub ed Email sono il subject e l'email dell'IdP di una persona
	// (l'email in minuscolo); può mancare uno dei due.
	Sub, Email string
	// ID e Nome sono quelli di un token API (model.APIKey).
	ID   uint
	Nome string
}

// DiPersona è la persona con quel subject ed email.
func DiPersona(sub, email string) Identita {
	sub = pulisci(sub, maxSub)
	email = strings.ToLower(pulisci(email, maxEmail))
	if sub == "" && email == "" {
		return Identita{}
	}
	return Identita{Tipo: Persona, Sub: sub, Email: email}
}

// DiAPIKey è il token API con quell'ID e nome.
func DiAPIKey(id uint, nome string) Identita {
	nome = pulisci(nome, maxNome)
	if id == 0 && nome == "" {
		return Identita{}
	}
	return Identita{Tipo: APIKey, ID: id, Nome: nome}
}

// DiToken è API_TOKEN o ADMIN_TOKEN.
func DiToken() Identita { return Identita{Tipo: Token} }

// DiSoggetto ricava l'identità dal Soggetto di un lancio salvato prima che
// il lancio portasse le identità (runctx.Lancio.Richiedenti): tipo e nome
// di policy.Soggetto. Il nome di una persona era l'email o, se l'IdP non la
// mandava, il subject, e non si sa quale: vale per entrambi. Una chiave API
// si riconosce allora solo dal nome. Un trigger è Ignoto; un tipo che non
// lancia a nome di qualcuno è nessuno.
func DiSoggetto(tipo, nome string) Identita {
	switch tipo {
	case Persona:
		return DiPersona(nome, nome)
	case APIKey:
		return DiAPIKey(0, nome)
	case Token:
		return DiToken()
	case "trigger":
		return Identita{Tipo: Ignoto}
	}
	return Identita{}
}

// Vuota dice se l'identità è nessuno.
func (i Identita) Vuota() bool { return i.Tipo == "" }
