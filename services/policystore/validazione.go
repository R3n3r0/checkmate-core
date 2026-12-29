package policystore

import (
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/segreti"
	"go-va-continous-scanner/services/accesso"
	"go-va-continous-scanner/services/policy"
)

// valida controlla la richiesta e la porta nella forma salvata: liste
// senza doppioni, effetti e origini nell'ordine in cui si mostrano, team e
// segreti in ordine alfabetico.
func valida(req Richiesta) (model.PolicyRule, error) {
	var r model.PolicyRule
	nome := strings.TrimSpace(req.Name)
	if nome == "" || utf8.RuneCountInString(nome) > MaxNome || haControllo(nome) {
		return r, fmt.Errorf("%w: name obbligatorio, al massimo %d caratteri su una riga", ErrNonValido, MaxNome)
	}
	desc := strings.TrimSpace(req.Description)
	if utf8.RuneCountInString(desc) > MaxDescrizione || haControllo(desc) {
		return r, fmt.Errorf("%w: description al massimo %d caratteri su una riga", ErrNonValido, MaxDescrizione)
	}
	team := strings.TrimSpace(req.Team)
	if team != "*" {
		if team = accesso.Normalizza(team); team == "" {
			return r, fmt.Errorf("%w: team deve essere \"*\" (tutti i team) o il nome di un team: minuscole, cifre, - e _", ErrNonValido)
		}
	}
	if req.IncludeShared && team != "*" {
		return r, fmt.Errorf("%w: include_shared vale solo con team \"*\": i workflow comuni non sono di un team", ErrNonValido)
	}
	var tranne []string
	for _, t := range req.ExceptTeams {
		n := accesso.Normalizza(t)
		if n == "" {
			return r, fmt.Errorf("%w: except_teams: team %q non valido: minuscole, cifre, - e _", ErrNonValido, t)
		}
		tranne = append(tranne, n)
	}
	slices.Sort(tranne)
	tranne = slices.Compact(tranne)
	if len(tranne) > accesso.MaxTeam {
		return r, fmt.Errorf("%w: except_teams al massimo %d team", ErrNonValido, accesso.MaxTeam)
	}
	var nomi []string
	for _, n := range req.Secrets {
		n = strings.TrimSpace(n)
		if !segreti.NomeValido(n) {
			return r, fmt.Errorf("%w: secrets: %q non è un nome di variabile (lettere, cifre e _, al massimo 128)", ErrNonValido, n)
		}
		nomi = append(nomi, n)
	}
	slices.Sort(nomi)
	nomi = slices.Compact(nomi)
	if len(nomi) > MaxSegreti {
		return r, fmt.Errorf("%w: secrets al massimo %d nomi", ErrNonValido, MaxSegreti)
	}
	var noti []string
	for _, e := range plugincontract.EffettiNoti {
		if e != plugincontract.EffectNone {
			noti = append(noti, string(e))
		}
	}
	effetti, err := inOrdine("effects", req.Effects, noti)
	if err != nil {
		return r, err
	}
	origini, err := inOrdine("origins", req.Origins, OriginiNote)
	if err != nil {
		return r, err
	}
	finestre, err := validaFinestre(req.Windows)
	if err != nil {
		return r, err
	}
	if req.OutsideWindows && len(finestre) == 0 {
		return r, fmt.Errorf("%w: outside_windows vale solo con windows", ErrNonValido)
	}
	esito := policy.EsitoNega
	switch strings.TrimSpace(req.Outcome) {
	case "", string(policy.EsitoNega):
	case string(policy.EsitoApprovazione):
		// Le stesse condizioni di una "nega": il nodo che le soddisfa
		// aspetta un'approvazione invece di fallire (passo 7).
		esito = policy.EsitoApprovazione
	case string(policy.EsitoConsenti):
		// Un ambito autorizzato: solo il team e i bersagli.
		if len(nomi) > 0 || len(effetti) > 0 || len(origini) > 0 || len(tranne) > 0 || req.IncludeShared {
			return r, fmt.Errorf("%w: una regola \"consenti\" è un ambito autorizzato: solo team e targets, senza secrets, effects, origins, except_teams e include_shared", ErrNonValido)
		}
		// Le finestre restringono quando una regola vale: su un ambito
		// autorizzato lo toglierebbero fuori orario, che è un "nega" scritto
		// al contrario. Le finestre valgono per "nega" e "approvazione".
		if len(finestre) > 0 {
			return r, fmt.Errorf("%w: windows vale solo nelle regole \"nega\" e \"approvazione\": per negare fuori da un orario usa una regola \"nega\" con outside_windows", ErrNonValido)
		}
		ambiti, err := validaAmbiti(req.Targets)
		if err != nil {
			return r, err
		}
		return model.PolicyRule{
			Name: nome, Description: desc, Team: team, Targets: strings.Join(ambiti, ","),
			Outcome: string(policy.EsitoConsenti),
		}, nil
	default:
		return r, fmt.Errorf("%w: outcome deve essere \"nega\", \"approvazione\" o \"consenti\"", ErrNonValido)
	}
	if len(req.Targets) > 0 {
		return r, fmt.Errorf("%w: targets vale solo nelle regole \"consenti\" (gli ambiti autorizzati)", ErrNonValido)
	}
	if len(nomi) == 0 && len(effetti) == 0 && len(origini) == 0 {
		return r, fmt.Errorf("%w: serve almeno una condizione fra secrets, effects e origins, anche con windows (per negare tutto a un team elenca gli effetti)", ErrNonValido)
	}
	return model.PolicyRule{
		Name: nome, Description: desc, Team: team, ExceptTeams: strings.Join(tranne, ","),
		Secrets: strings.Join(nomi, ","), Effects: strings.Join(effetti, ","), Origins: strings.Join(origini, ","),
		Windows: strings.Join(finestre, SeparatoreFinestre), OutsideWindows: req.OutsideWindows,
		IncludeShared: req.IncludeShared, Outcome: string(esito),
	}, nil
}
