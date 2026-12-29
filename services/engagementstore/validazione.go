package engagementstore

import (
	"fmt"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugins/segreti"
	"go-va-continous-scanner/services/accesso"
	"go-va-continous-scanner/services/policy"
)

// valida controlla la richiesta e la porta nella forma salvata.
func valida(req Richiesta) (model.Engagement, error) {
	var e model.Engagement
	team := strings.TrimSpace(req.Team)
	if team = accesso.Normalizza(team); team == "" {
		return e, fmt.Errorf("%w: team deve essere il nome di un team: minuscole, cifre, - e _", ErrNonValido)
	}
	nome := strings.TrimSpace(req.Nome)
	if nome == "" || utf8.RuneCountInString(nome) > MaxNome || haControllo(nome) {
		return e, fmt.Errorf("%w: nome obbligatorio, al massimo %d caratteri su una riga", ErrNonValido, MaxNome)
	}
	desc := strings.TrimSpace(req.Descrizione)
	if utf8.RuneCountInString(desc) > MaxDescrizione || haControllo(desc) {
		return e, fmt.Errorf("%w: descrizione al massimo %d caratteri su una riga", ErrNonValido, MaxDescrizione)
	}
	targets, err := validaTargets(req.Targets)
	if err != nil {
		return e, err
	}
	finestre, err := validaFinestre(req.Finestre)
	if err != nil {
		return e, err
	}
	liv, err := policy.ParseLivelloIngaggio(strings.TrimSpace(req.Livello))
	if err != nil {
		return e, fmt.Errorf("%w: %v", ErrNonValido, err)
	}
	segr, err := validaSegreti(req.RiferimentiSegreti)
	if err != nil {
		return e, err
	}
	return model.Engagement{
		Team: team, Nome: nome, Descrizione: desc,
		Targets: strings.Join(targets, ","), Finestre: strings.Join(finestre, policy.SeparatoreFinestre),
		Livello: string(liv), RiferimentiSegreti: strings.Join(segr, ","),
	}, nil
}

// validaTargets controlla il perimetro: da 1 a MaxTargets voci, ciascuna
// valida per policy.OpzioniPerimetro (niente "*", reti non troppo ampie, nomi
// validi, niente link-local/metadata, niente DNS). Le ritorna normalizzate,
// senza doppioni e in ordine. Almeno una: un perimetro vuoto negherebbe ogni
// bersaglio, ma è un errore di configurazione facile da fare per sbaglio.
func validaTargets(voci []string) ([]string, error) {
	var out []string
	for _, v := range voci {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		m, err := policy.ParseModello(v, policy.OpzioniPerimetro)
		if err != nil {
			return nil, fmt.Errorf("%w: targets: %v", ErrNonValido, err)
		}
		out = append(out, m.String())
	}
	slices.Sort(out)
	out = slices.Compact(out)
	if len(out) == 0 || len(out) > MaxTargets {
		return nil, fmt.Errorf("%w: il perimetro vuole da 1 a %d targets (host, *.dominio, IP o reti fino a /16)", ErrNonValido, MaxTargets)
	}
	return out, nil
}

// validaFinestre controlla le finestre: al massimo MaxFinestre, ciascuna valida
// per policy.ParseFinestra (fuso IANA compreso). Nel testo canonico, senza
// doppioni e nell'ordine dato.
func validaFinestre(voci []string) ([]string, error) {
	var out []string
	for _, v := range voci {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		f, err := policy.ParseFinestra(v)
		if err != nil {
			return nil, fmt.Errorf("%w: finestre: %v", ErrNonValido, err)
		}
		if c := f.String(); !slices.Contains(out, c) {
			out = append(out, c)
		}
	}
	if len(out) > MaxFinestre {
		return nil, fmt.Errorf("%w: finestre al massimo %d", ErrNonValido, MaxFinestre)
	}
	return out, nil
}

// validaSegreti controlla i riferimenti NOME@host (schema PLUGIN_SECRET_HOSTS):
// SOLO nomi di variabili e host, mai valori. Il nome deve essere un nome di
// variabile (segreti.NomeValido); l'host un modello di policy.OpzioniSegreti
// (host, *.dominio, rete CIDR o "*"). Senza doppioni e in ordine.
func validaSegreti(voci []string) ([]string, error) {
	var out []string
	for _, v := range voci {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		nome, host, ok := strings.Cut(v, "@")
		nome, host = strings.TrimSpace(nome), strings.TrimSpace(host)
		if !ok || nome == "" || host == "" {
			return nil, fmt.Errorf("%w: riferimenti_segreti: %q non è nella forma NOME@host", ErrNonValido, v)
		}
		if !segreti.NomeValido(nome) {
			return nil, fmt.Errorf("%w: riferimenti_segreti: %q non è un nome di variabile (lettere, cifre e _, al massimo 128)", ErrNonValido, nome)
		}
		if host != "*" {
			if _, err := policy.ParseModello(host, policy.OpzioniSegreti); err != nil {
				return nil, fmt.Errorf("%w: riferimenti_segreti: host %q non valido: %v", ErrNonValido, host, err)
			}
		}
		out = append(out, nome+"@"+host)
	}
	slices.Sort(out)
	out = slices.Compact(out)
	if len(out) > MaxSegreti {
		return nil, fmt.Errorf("%w: riferimenti_segreti al massimo %d", ErrNonValido, MaxSegreti)
	}
	return out, nil
}

// haControllo dice se s ha caratteri di controllo, di formato o separatori di
// riga: nome e descrizione finiscono nel motivo di una decisione, che sta su
// una riga, e non devono poterlo capovolgere o spezzare.
func haControllo(s string) bool {
	return strings.ContainsFunc(s, func(r rune) bool {
		return unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp)
	})
}

// clip taglia s a n byte senza spezzare un carattere.
func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}
