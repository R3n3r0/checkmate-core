package main

import (
	"regexp"
	"strconv"
	"strings"
)

// --- piano dell'Automation Framework ---

// Strutture del piano: i campi sono quelli documentati dell'Automation
// Framework di ZAP 2.17. Il piano si genera con yaml.v3 da valori validati:
// niente testo della config concatenato nel YAML.
type piano struct {
	Env  ambientePiano `yaml:"env"`
	Jobs []lavoroPiano `yaml:"jobs"`
}

type ambientePiano struct {
	Contexts   []contestoPiano `yaml:"contexts"`
	Parameters map[string]any  `yaml:"parameters"`
}

type contestoPiano struct {
	Name         string   `yaml:"name"`
	URLs         []string `yaml:"urls"`
	IncludePaths []string `yaml:"includePaths"`
	ExcludePaths []string `yaml:"excludePaths,omitempty"`
}

type lavoroPiano struct {
	Type        string           `yaml:"type"`
	Name        string           `yaml:"name,omitempty"`
	Parameters  map[string]any   `yaml:"parameters,omitempty"`
	Rules       []map[string]any `yaml:"rules,omitempty"`
	Risks       []string         `yaml:"risks,omitempty"`
	Confidences []string         `yaml:"confidences,omitempty"`
}

const nomeContesto = "checkmate"

// regexOrigine e' la regex (Java) delle URL dell'origine: la porta di
// default puo' esserci o no.
func regexOrigine(b bersaglio) string {
	hp := regexp.QuoteMeta(b.host)
	if strings.Contains(b.host, ":") {
		hp = `\[` + hp + `\]`
	}
	porta := ":" + strconv.Itoa(b.porta)
	if (b.schema == "https" && b.porta == 443) || (b.schema == "http" && b.porta == 80) {
		porta = "(" + porta + ")?"
	}
	return "^" + b.schema + "://" + hp + porta
}

// Piano costruisce il piano. Lo scope e' la sola origine del bersaglio: lo
// spider non segue link verso altri host, e la scansione passiva guarda solo
// cio' che sta nello scope. Lo spider non invia moduli (processForm e
// postForm spenti): un modulo inviato e' una scrittura sul sito.
func Piano(imp impostazioni, b bersaglio, spec *specRidotta, dirRapporto string) piano {
	o := regexOrigine(b)
	ctx := contestoPiano{Name: nomeContesto, URLs: []string{b.url}, IncludePaths: []string{o + "(/.*)?$"}}
	for _, e := range imp.esclusi {
		ctx.ExcludePaths = append(ctx.ExcludePaths, o+regexp.QuoteMeta(e)+".*")
	}
	p := piano{Env: ambientePiano{
		Contexts: []contestoPiano{ctx},
		Parameters: map[string]any{
			"failOnError":       true,
			"failOnWarning":     false,
			"continueOnFailure": false,
			"progressToStdout":  true,
		},
	}}
	pc := lavoroPiano{Type: "passiveScan-config", Parameters: map[string]any{
		"maxAlertsPerRule":         0,
		"scanOnlyInScope":          true,
		"maxBodySizeInBytesToScan": 0,
		"enableTags":               false,
		"disableAllRules":          false,
	}}
	for _, r := range imp.regole {
		pc.Rules = append(pc.Rules, map[string]any{"id": r, "threshold": "off"})
	}
	p.Jobs = append(p.Jobs, pc)
	if spec != nil && spec.File != "" {
		p.Jobs = append(p.Jobs, lavoroPiano{Type: "openapi", Parameters: map[string]any{
			"apiFile":   spec.File,
			"targetUrl": b.url,
			"context":   nomeContesto,
		}})
	}
	p.Jobs = append(p.Jobs, lavoroPiano{Type: "spider", Parameters: map[string]any{
		"context":                      nomeContesto,
		"url":                          b.url,
		"maxDuration":                  imp.spider,
		"maxDepth":                     imp.profondita,
		"maxChildren":                  imp.figli,
		"acceptCookies":                true,
		"handleODataParametersVisited": false,
		"parseComments":                true,
		"parseGit":                     false,
		"parseRobotsTxt":               true,
		"parseSitemapXml":              true,
		"parseSVNEntries":              false,
		"postForm":                     false,
		"processForm":                  false,
		"sendRefererHeader":            true,
		"threadCount":                  2,
	}})
	p.Jobs = append(p.Jobs, lavoroPiano{Type: "passiveScan-wait", Parameters: map[string]any{"maxDuration": imp.passiva}})
	p.Jobs = append(p.Jobs, lavoroPiano{
		Type: "report",
		Parameters: map[string]any{
			"template":    "traditional-json",
			"reportDir":   dirRapporto,
			"reportFile":  "zap-report",
			"reportTitle": "checkmate zap-baseline",
		},
		Risks:       []string{"info", "low", "medium", "high"},
		Confidences: []string{"low", "medium", "high", "confirmed"},
	})
	return p
}
