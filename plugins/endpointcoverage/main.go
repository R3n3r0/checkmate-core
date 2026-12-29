// endpoint-coverage confronta i dispositivi dell'EDR e dell'MDM con gli host
// scoperti dagli scanner (smb-audit, port-scan, nmap-scan, un CSV) e con i
// computer di Active Directory (ad-ldap-audit). Segnala gli host senza
// agente, con l'agente stantio o compromesso, con l'antivirus disattivato e
// i dispositivi non conformi.
//
// Fonti, nella prima fase: Microsoft Defender for Endpoint (API machines) e
// Intune (Microsoft Graph, managedDevices), con una sola app Entra ID e
// permessi applicativi di sola lettura. Le licenze e l'app sono del
// cliente. Solo GET: nessuna azione sui dispositivi (isolamento, scansione,
// offboarding).
//
// Il confronto e' per nome (FQDN, poi nome breve se uno dei due non ha il
// dominio) e per IP. Un match ambiguo (piu' dispositivi con lo stesso nome
// breve, lo stesso nome breve in un altro dominio, un host con il solo IP
// che nessun dispositivo riporta) finisce nell'uscita uncertain, mai fra i
// non protetti: un falso "senza EDR" fa perdere tempo e fiducia.
//
// I finding endpoint-coverage escono solo se ogni fonte e' stata letta per
// intero, paginazione compresa: un elenco a meta' farebbe sembrare scoperti
// gli host delle pagine mancanti.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugincontract/serve"
)

func (endpointcoverage) Execute(ctx context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	cfg, err := leggiConfig(in.Config)
	if err != nil {
		return plugincontract.Output{}, err
	}
	o, err := preparaOpzioni(cfg)
	if err != nil {
		return plugincontract.Output{}, err
	}
	// Le porte si leggono per nome: con un solo ingresso arrivato, la
	// tolleranza di xform.SoloValore scambierebbe computers per discovered.
	scoperti, haScoperti := in.Data["discovered"]
	computer, haComputer := in.Data["computers"]
	if !haScoperti && !haComputer {
		return plugincontract.Output{}, fmt.Errorf("nessun host in ingresso: collega discovered (smb-audit, port-scan, csv) o computers (ad-ldap-audit)")
	}
	ingressi := 0
	if haScoperti {
		ingressi++
	}
	if haComputer {
		ingressi++
	}

	voci, avvisi, troncati, err := RaccogliVoci(scoperti, computer, o)
	if err != nil {
		return plugincontract.Output{}, err
	}

	ctx, cancel := context.WithTimeout(ctx, durataMassima)
	defer cancel()
	var elenchi []Elenco
	if o.fonti[fonteDefender] {
		c, cn := context.WithTimeout(ctx, o.timeout*20)
		elenchi = append(elenchi, leggiDefender(c, o))
		cn()
	}
	if o.fonti[fonteIntune] {
		c, cn := context.WithTimeout(ctx, o.timeout*20)
		elenchi = append(elenchi, leggiIntune(c, o))
		cn()
	}
	if err := ctx.Err(); err != nil {
		return plugincontract.Output{}, fmt.Errorf("interrotto: %w", err)
	}

	esito := Confronta(voci, elenchi, o)
	esito.Avvisi = append(avvisi, esito.Avvisi...)
	completo, motivo := true, ""
	for _, e := range elenchi {
		if e.Errore != "" {
			completo, motivo = false, e.Fonte+": "+e.Errore
			break
		}
	}
	if completo && troncati {
		completo, motivo = false, fmt.Sprintf("host oltre %d (max_discovered)", o.maxScoperti)
	}
	if completo && cfg.ExpectedInputs > 0 && ingressi < cfg.ExpectedInputs {
		completo, motivo = false, fmt.Sprintf("arrivati %d ingressi su %d attesi (expected_inputs)", ingressi, cfg.ExpectedInputs)
	}
	dati := map[string]any{}
	if completo {
		dati["uncovered"] = esito.Scoperti
		dati["covered"] = esito.Coperti
		dati["uncertain"] = esito.Incerti
		dati[plugincontract.FindingsPort] = plugincontract.FindingsData(esito.Findings)
	} else {
		esito.Avvisi = append(esito.Avvisi, "uscite uncovered, covered, uncertain e findings non emesse: "+motivo)
	}
	dati["result"] = esito.risultato(elenchi, len(voci), completo)
	render, _ := json.Marshal(map[string]any{"rows": esito.Righe})
	return plugincontract.Output{Data: dati, Render: render}, nil
}

// adesso e' sostituibile nei test.
var adesso = time.Now

func contiene(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func main() { serve.Serve(endpointcoverage{}) }
