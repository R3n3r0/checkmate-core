package policystore

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/services/policy"
)

// Vista è una regola come la mostra la console: quelle del DB e, in sola
// lettura, quelle delle variabili.
type Vista struct {
	// ID è quello della decisione: "db:<id>" o "env:VARIABILE:NOME".
	ID string `json:"id"`
	// DBID è l'ID della riga, per PUT e DELETE; 0 per le regole env.
	DBID           uint       `json:"db_id,omitempty"`
	Source         string     `json:"source"`
	ReadOnly       bool       `json:"read_only"`
	Name           string     `json:"name"`
	Description    string     `json:"description"`
	Team           string     `json:"team"`
	ExceptTeams    []string   `json:"except_teams"`
	Secrets        []string   `json:"secrets"`
	Effects        []string   `json:"effects"`
	Origins        []string   `json:"origins"`
	Windows        []string   `json:"windows"`
	OutsideWindows bool       `json:"outside_windows"`
	IncludeShared  bool       `json:"include_shared"`
	Outcome        string     `json:"outcome"`
	Targets        []string   `json:"targets"`
	Enabled        bool       `json:"enabled"`
	CreatedBy      string     `json:"created_by,omitempty"`
	UpdatedBy      string     `json:"updated_by,omitempty"`
	CreatedAt      *time.Time `json:"created_at,omitempty"`
	UpdatedAt      *time.Time `json:"updated_at,omitempty"`
}

// lista legge una colonna con le voci separate da virgole.
func lista(s string) []string {
	if s == "" {
		return []string{}
	}
	return strings.Split(s, ",")
}

// listaFinestre legge la colonna Windows.
func listaFinestre(s string) []string {
	if s == "" {
		return []string{}
	}
	return strings.Split(s, SeparatoreFinestre)
}

// VistaDi converte la riga.
func VistaDi(r model.PolicyRule) Vista {
	c, u := r.CreatedAt, r.UpdatedAt
	return Vista{
		ID: Prefisso + strconv.FormatUint(uint64(r.ID), 10), DBID: r.ID, Source: policy.OrigineDB,
		Name: r.Name, Description: r.Description, Team: r.Team, ExceptTeams: lista(r.ExceptTeams),
		Secrets: lista(r.Secrets), Effects: lista(r.Effects), Origins: lista(r.Origins),
		Windows: listaFinestre(r.Windows), OutsideWindows: r.OutsideWindows,
		IncludeShared: r.IncludeShared, Outcome: r.Outcome, Targets: lista(r.Targets), Enabled: r.Enabled,
		CreatedBy: r.CreatedBy, UpdatedBy: r.UpdatedBy, CreatedAt: &c, UpdatedAt: &u,
	}
}

// vistaEnv descrive una regola delle variabili.
func vistaEnv(r policy.Regola) Vista {
	v := Vista{
		ID: r.ID, Source: policy.OrigineEnv, ReadOnly: true, Team: r.Team,
		ExceptTeams: nonNil(r.TranneTeam), Secrets: nonNil(r.Segreti), Effects: nonNil(r.Effetti),
		Origins: nonNil(r.Origini), Windows: []string{}, IncludeShared: r.AncheComuni, Outcome: string(r.Esito), Targets: []string{}, Enabled: true,
	}
	if strings.HasPrefix(r.ID, "env:"+policy.EnvSegretiTeam+":") && len(r.Segreti) == 1 {
		v.Name = policy.EnvSegretiTeam + ": " + r.Segreti[0]
		v.Description = fmt.Sprintf("la variabile %s si usa solo dai workflow dei team elencati in %s (except_teams)", r.Segreti[0], policy.EnvSegretiTeam)
	} else {
		v.Name = r.ID
	}
	return v
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return slices.Clone(s)
}

// regolaDi converte la riga nella regola della decisione. Un ambito che non
// si legge (una riga cambiata a mano nel DB) si salta e si logga: un ambito
// in meno restringe, non allarga.
func regolaDi(r model.PolicyRule) policy.Regola {
	vuota := func(s string) []string {
		if s == "" {
			return nil
		}
		return strings.Split(s, ",")
	}
	reg := policy.Regola{
		ID: Prefisso + strconv.FormatUint(uint64(r.ID), 10), Nome: r.Name, Descrizione: r.Description,
		Team: r.Team, AncheComuni: r.IncludeShared, Origine: policy.OrigineDB,
		Segreti: vuota(r.Secrets), Effetti: vuota(r.Effects), Origini: vuota(r.Origins),
		TranneTeam: vuota(r.ExceptTeams), Esito: policy.Esito(r.Outcome),
	}
	if reg.Esito != policy.EsitoConsenti {
		reg.Finestre, reg.FuoriFinestre = finestreDi(reg.ID, r.Windows, r.OutsideWindows)
		return reg
	}
	for _, v := range vuota(r.Targets) {
		m, err := policy.ParseModello(v, policy.OpzioniPerimetro)
		if err != nil {
			logger.LogErrorWithLine(err, fmt.Sprintf("policy: ambito %q della regola %s ignorato", v, reg.ID))
			continue
		}
		reg.Bersagli = append(reg.Bersagli, m)
	}
	return reg
}

// finestreDi legge le finestre di una riga. Una finestra che non si legge
// (una riga cambiata a mano, un fuso che i dati del binario non hanno, o
// salvata prima che ParseFinestra rifiutasse fusi come europe/rome,
// Etc/GMT+1, EST o CET) si logga con ATTENZIONE e si tratta in modo da
// restringere: senza OutsideWindows la regola
// vale sempre (si tolgono tutte le finestre: toglierne una sola la farebbe
// valere meno spesso); con OutsideWindows si salta quella finestra, e la
// regola vale in più ore. Senza finestre leggibili vale sempre.
func finestreDi(id, col string, fuori bool) ([]policy.Finestra, bool) {
	if col == "" {
		return nil, false
	}
	var out []policy.Finestra
	for _, v := range strings.Split(col, SeparatoreFinestre) {
		f, err := policy.ParseFinestra(v)
		if err != nil {
			logger.LogErrorWithLine(err, fmt.Sprintf("ATTENZIONE policy: finestra %q della regola %s non valida: si ignora restringendo (senza outside_windows la regola vale sempre); correggila scrivendo il fuso con il nome IANA del luogo", v, id))
			if !fuori {
				return nil, false
			}
			continue
		}
		out = append(out, f)
	}
	if len(out) == 0 {
		return nil, false
	}
	return out, fuori
}
