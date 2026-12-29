package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
)

// formatoPiano e' la versione della forma del piano: un piano di un'altra
// versione viene rifiutato in apply.
const formatoPiano = 1

// Tipi di correzione.
const (
	tipoBump = "dependency-bump"
	tipoIaC  = "iac-template"
)

// Tetti del piano.
const (
	maxModifiche   = 50
	maxRiga        = 4096
	maxRigheEsiti  = 200
	maxRiepilogo   = 300
	maxVulnCorpo   = 50
	maxNomePacch   = 214
	maxSlug        = 40
	lunghezzaID    = 12
	maxTestoPiano  = 2000
	maxBytePiano   = 4 << 20
	kindPacchetto  = "package-vuln"
	kindMisconfigI = "iac-misconfig"
)

// VocePiano e' una PR del piano: un file, le righe esatte da cambiare.
type VocePiano struct {
	ID        string     `json:"id"`
	Tipo      string     `json:"type"`
	Ramo      string     `json:"branch"`
	File      string     `json:"file"`
	Titolo    string     `json:"title"`
	Modifiche []Modifica `json:"changes"`
	// Bump di una dipendenza.
	Ecosistema string `json:"ecosystem,omitempty"`
	Pacchetto  string `json:"package,omitempty"`
	Da         string `json:"from,omitempty"`
	A          string `json:"to,omitempty"`
	// Vulnerabilita' corrette dal bump (ID OSV) e quelle che restano.
	Vulnerabilita []string `json:"fixes,omitempty"`
	Restano       []string `json:"still_open,omitempty"`
	// Patch IaC.
	Modello     string   `json:"template,omitempty"`
	Check       []string `json:"checks,omitempty"`
	Descrizione string   `json:"description,omitempty"`
	// Finding sono le impronte dei finding che la PR corregge.
	Finding []string `json:"findings"`
}

// Piano e' l'uscita plan del dry run e l'ingresso plan di apply.
type Piano struct {
	Formato  int    `json:"format"`
	Provider string `json:"provider"`
	BaseURL  string `json:"base_url"`
	Repo     string `json:"repo"`
	RamoBase string `json:"base_branch"`
	// Riepilogo e' una riga per PR, per chi approva. Sta prima delle voci:
	// approval-gate mette nella richiesta i primi 4 KiB del JSON.
	Riepilogo []string `json:"summary"`
	// Digest e' sha256 del piano senza il digest: un piano cambiato dopo il
	// dry run (a mano, da un nodo in mezzo) non corrisponde piu'.
	Digest string      `json:"digest"`
	Items  []VocePiano `json:"items"`
}

// calcolaDigest ritorna lo sha256 del piano con Digest vuoto.
func calcolaDigest(p Piano) string {
	p.Digest = ""
	b, _ := json.Marshal(p)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// idVoce deriva l'identificativo di una PR dal suo contenuto: repository,
// branch di destinazione, file e righe. La stessa correzione ha sempre lo
// stesso branch, e un branch che esiste gia' non si riapre.
func idVoce(imp impostazioni, base string, v VocePiano) string {
	h := sha256.New()
	for _, s := range []string{imp.Provider, strings.ToLower(imp.host), strings.ToLower(imp.Repo), base, v.Tipo, v.File} {
		h.Write([]byte(s))
		h.Write([]byte{0})
	}
	for _, m := range v.Modifiche {
		h.Write([]byte(strconv.Itoa(m.Riga)))
		h.Write([]byte{0})
		h.Write([]byte(m.Prima))
		h.Write([]byte{0})
		h.Write([]byte(m.Dopo))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))[:lunghezzaID]
}

var caratteriSlug = regexp.MustCompile(`[^a-z0-9._-]+`)

// slug rende un nome leggibile in un branch.
func slug(s string) string {
	s = caratteriSlug.ReplaceAllString(strings.ToLower(s), "-")
	s = strings.Trim(s, "-._")
	for strings.Contains(s, "..") {
		s = strings.ReplaceAll(s, "..", ".")
	}
	if len(s) > maxSlug {
		s = strings.Trim(s[len(s)-maxSlug:], "-._")
	}
	if s == "" {
		s = "fix"
	}
	return s
}

func ramoVoce(imp impostazioni, nome, id string) string {
	return imp.Prefisso + slug(nome) + "-" + id
}
