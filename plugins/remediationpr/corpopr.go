package main

import (
	"fmt"
	"regexp"
	"strings"

	"go-va-continous-scanner/plugins/consegna"
)

// comandiLock dice come rigenerare il lockfile dopo il bump.
var comandiLock = map[string]string{
	"Go":    "go mod tidy",
	"npm":   "npm install (o yarn / pnpm install)",
	"PyPI":  "pip-compile, poetry lock o l'equivalente del progetto",
	"Maven": "mvn -U verify",
}

// corpoPR e' la descrizione della PR. I campi arrivano da finding e
// file del repository: passano tutti dall'escape Markdown, senza menzioni.
func corpoPR(v VocePiano) string {
	esc := func(s string) string { return consegna.NeutralizzaMenzioni(consegna.EscapeMarkdown(s)) }
	var b strings.Builder
	b.WriteString("Correzione proposta da checkmate (remediation-pr) dopo l'approvazione di una persona. La PR e' in bozza e non viene mai unita in automatico: va rivista e unita da chi mantiene il repository.\n\n")
	if v.Tipo == tipoBump {
		fmt.Fprintf(&b, "## Aggiornamento di %s\n\n", esc(v.Pacchetto))
		fmt.Fprintf(&b, "- Ecosistema: %s\n- File: %s\n- Da %s a %s (solo patch o minor)\n", esc(v.Ecosistema), esc(v.File), esc(v.Da), esc(v.A))
		if len(v.Vulnerabilita) > 0 {
			b.WriteString("\n### Vulnerabilita' corrette\n\n")
			for _, id := range primi(v.Vulnerabilita, maxVulnCorpo) {
				fmt.Fprintf(&b, "- %s\n", linkOSV(id))
			}
		}
		if len(v.Restano) > 0 {
			b.WriteString("\n### Vulnerabilita' che restano aperte\n\nNessuna versione corretta nello stesso ramo (servirebbe una major):\n\n")
			for _, id := range primi(v.Restano, maxVulnCorpo) {
				fmt.Fprintf(&b, "- %s\n", linkOSV(id))
			}
		}
		cmd := comandiLock[v.Ecosistema]
		if cmd == "" {
			cmd = "il package manager del progetto"
		}
		fmt.Fprintf(&b, "\n### Lockfile\n\nIl lockfile **non** e' rigenerato: checkmate non esegue il package manager. Va rigenerato dalla CI o a mano (%s) prima di unire.\n", esc(cmd))
	} else {
		fmt.Fprintf(&b, "## Patch dell'infrastruttura: %s\n\n%s\n\n- File: %s\n- Modello revisionato: %s\n- Check: %s\n",
			esc(v.Titolo), esc(v.Descrizione), esc(v.File), esc(v.Modello), esc(strings.Join(v.Check, ", ")))
	}
	b.WriteString("\n### Righe cambiate\n\n")
	var diff strings.Builder
	for _, m := range v.Modifiche {
		fmt.Fprintf(&diff, "@@ riga %d @@\n-%s\n+%s\n", m.Riga, strings.TrimSuffix(m.Prima, "\r"), strings.TrimSuffix(m.Dopo, "\r"))
	}
	b.WriteString(consegna.CodiceRecintato(diff.String(), "diff"))
	fmt.Fprintf(&b, "\n\n<sub>checkmate:remediation=%s</sub>\n", v.ID)
	return b.String()
}

var reIDVuln = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,80}$`)

func linkOSV(id string) string {
	if !reIDVuln.MatchString(id) {
		return consegna.EscapeMarkdown(troncaTesto(id, 80))
	}
	return fmt.Sprintf("[%s](https://osv.dev/vulnerability/%s)", consegna.EscapeMarkdown(id), id)
}
