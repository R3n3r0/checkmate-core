package flow

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/pluginhost"
	"go-va-continous-scanner/services/policy"
	"go-va-continous-scanner/services/policy/nodo"
	"go-va-continous-scanner/services/runctx"
	"slices"
	"strings"
)

// improntaPolicy è lo sha256 di ciò che un'approvazione della policy
// approva: workflow, nodo, plugin con la sua versione e l'impronta del suo
// manifest (improntaManifest), giro, config (canonica: senza spazi e con le
// chiavi in ordine) e bersagli raccolti (già normalizzati e ordinati), con
// quelli ambigui. Gli ingressi interi entrano solo quando i bersagli non
// bastano a dire cosa fa il nodo: per un plugin che scrive fuori
// (writes:external, i cui ingressi sono ciò che scrive) o quando la
// raccolta dei bersagli è incompleta. Così una ripresa che ricalcola un
// ingresso con un orario diverso non chiede di nuovo, ma un bersaglio in più
// sì, e così un plugin aggiornato (un'altra versione, altri effetti, un
// altro schema) chiede una nuova approvazione. Entrano anche l'ingaggio del
// run e la sua versione (ingaggioID+ingaggioVersione, §2.4): un ingaggio
// modificato (versione incrementata) o non più attivo dopo l'approvazione la
// invalida, così un nodo non parte con un perimetro che una persona non ha più
// approvato. Entrano anche lo sha256 del
// binario installato e le capability concesse (pluginhost.Binario): un
// binario reinstallato con la stessa versione e lo stesso manifest, o una
// capability concessa mentre la richiesta aspetta, non è più quello che si
// è approvato. Un plugin che non passa dall'installazione (integrato,
// caricato dal disco) li ha vuoti, e l'impronta resta quella del manifest.
func improntaPolicy(wfID uint, n model.Node, m plugincontract.Manifest, bin pluginhost.Binario, iterazione string, config json.RawMessage, rc nodo.Raccolta, ingressi map[string]any, scrive bool, ingaggioID, ingaggioVersione uint) (string, error) {
	man, err := improntaManifest(m)
	if err != nil {
		return "", errors.New("manifest del plugin non serializzabile: non si può legare all'approvazione chiesta dalla policy")
	}
	v := struct {
		Workflow         uint            `json:"workflow"`
		Nodo             uint            `json:"nodo"`
		Plugin           string          `json:"plugin"`
		Versione         string          `json:"versione"`
		Manifest         string          `json:"manifest"`
		Iterazione       string          `json:"iterazione"`
		Config           json.RawMessage `json:"config"`
		Bersagli         []string        `json:"bersagli"`
		Ambigui          []string        `json:"ambigui"`
		Incompleti       bool            `json:"incompleti"`
		Fuori            int             `json:"fuori"`
		Ingressi         string          `json:"ingressi,omitempty"`
		Binario          string          `json:"binario,omitempty"`
		Concesse         []string        `json:"concesse,omitempty"`
		Ingaggio         uint            `json:"ingaggio,omitempty"`
		IngaggioVersione uint            `json:"ingaggio_versione,omitempty"`
	}{wfID, n.ID, n.PluginID, m.Version, man, iterazione, configCanonica(string(config)), rc.Bersagli, rc.Ambigui, rc.ForseAltri, rc.Fuori, "",
		bin.Checksum, capabilitiesOrdinate(bin.Capabilities), ingaggioID, ingaggioVersione}
	if scrive || rc.ForseAltri || rc.Fuori > 0 {
		h, err := improntaJSON(ingressi)
		if err != nil {
			return "", errors.New("ingressi del nodo non serializzabili: non si possono legare all'approvazione chiesta dalla policy")
		}
		v.Ingressi = h
	}
	return improntaJSON(v)
}

// capabilitiesOrdinate è caps in ordine, senza toccare l'originale:
// l'ordine in cui sono state concesse non cambia ciò che si approva.
func capabilitiesOrdinate(caps []string) []string {
	if len(caps) == 0 {
		return nil
	}
	out := slices.Clone(caps)
	slices.Sort(out)
	return out
}

// improntaManifest è lo sha256 delle parti del manifest che dicono cosa fa
// il plugin: versione dell'API, effetti, rete fuori da netguard, proxy
// netguard, comandi e capability richiesti, contesti e schema della config
// (canonico). Descrizione, esempi, porte e UI non cambiano ciò che si
// approva e restano fuori: una scheda riscritta non chiede di nuovo.
func improntaManifest(m plugincontract.Manifest) (string, error) {
	return improntaJSON(struct {
		APIVersion    int                     `json:"api_version"`
		Effetti       []plugincontract.Effect `json:"effetti"`
		RawNetwork    bool                    `json:"raw_network"`
		NetguardProxy bool                    `json:"netguard_proxy"`
		Requires      []string                `json:"requires"`
		Capabilities  []string                `json:"capabilities"`
		Context       []string                `json:"context"`
		Schema        json.RawMessage         `json:"schema"`
	}{m.APIVersion, m.Effects, m.RawNetwork, m.NetguardProxy, m.Requires, m.Capabilities, m.Context, configCanonica(string(m.ConfigSchema))})
}

// improntaJSON è lo sha256 del JSON canonico di v, dopo un giro di
// decodifica: un valore appena uscito da un plugin e lo stesso valore
// riletto dagli esiti salvati hanno la stessa impronta.
func improntaJSON(v any) (string, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	var g any
	if err := json.Unmarshal(b, &g); err != nil {
		return "", err
	}
	if b, err = json.Marshal(g); err != nil {
		return "", err
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:]), nil
}

// riassuntoPolicy è il riassunto per chi decide: regola, motivo, nodo,
// plugin, giro, chi ha lanciato il run, la config (troncata) e i bersagli
// (i primi maxBersagliRiassunto, con quanti sono).
func riassuntoPolicy(d policy.Decisione, motivo string, n model.Node, iterazione string, config json.RawMessage, rc nodo.Raccolta, l runctx.Lancio) string {
	cfg := any(configCanonica(string(config)))
	if c := cfg.(json.RawMessage); len(c) > maxConfigRiassunto {
		cfg = strings.ToValidUTF8(string(c[:maxConfigRiassunto]), "") + "…"
	}
	bersagli := rc.Bersagli
	if len(bersagli) > maxBersagliRiassunto {
		bersagli = bersagli[:maxBersagliRiassunto]
	}
	if bersagli == nil {
		bersagli = []string{}
	}
	v := map[string]any{
		"regola": d.Regola, "motivo": motivo, "nodo": n.Name, "node_id": n.ID, "plugin": n.PluginID,
		"config": cfg, "bersagli": bersagli, "bersagli_totali": len(rc.Bersagli) + rc.Fuori,
	}
	if iterazione != "" {
		v["iterazione"] = iterazione
	}
	if rc.ForseAltri || rc.Fuori > 0 {
		v["bersagli_incompleti"] = true
	}
	if len(rc.Ambigui) > 0 {
		v["bersagli_ambigui"] = rc.Ambigui
	}
	if l.Soggetto.Tipo != "" {
		v["lanciato_da"] = strings.TrimSpace(l.Soggetto.Tipo + " " + l.Soggetto.Nome)
	}
	if l.Origine != "" {
		v["origine"] = l.Origine
	}
	b, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	return string(b)
}
