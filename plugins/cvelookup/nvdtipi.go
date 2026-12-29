package main

import "strings"

type rispostaNVD struct {
	ResultsPerPage  int `json:"resultsPerPage"`
	StartIndex      int `json:"startIndex"`
	TotalResults    int `json:"totalResults"`
	Vulnerabilities []struct {
		CVE cveNVD `json:"cve"`
	} `json:"vulnerabilities"`
}

type cveNVD struct {
	ID           string `json:"id"`
	Published    string `json:"published"`
	LastModified string `json:"lastModified"`
	VulnStatus   string `json:"vulnStatus"`
	Descriptions []struct {
		Lang  string `json:"lang"`
		Value string `json:"value"`
	} `json:"descriptions"`
	Metrics struct {
		V40 []metricaNVD `json:"cvssMetricV40"`
		V31 []metricaNVD `json:"cvssMetricV31"`
		V30 []metricaNVD `json:"cvssMetricV30"`
		V2  []metricaNVD `json:"cvssMetricV2"`
	} `json:"metrics"`
	Weaknesses []struct {
		Description []struct {
			Lang  string `json:"lang"`
			Value string `json:"value"`
		} `json:"description"`
	} `json:"weaknesses"`
	References []struct {
		URL string `json:"url"`
	} `json:"references"`
}

// metricaNVD: nelle v3.x e v4 baseSeverity sta in cvssData, nella v2 accanto.
type metricaNVD struct {
	Source   string `json:"source"`
	Type     string `json:"type"`
	CvssData struct {
		Version      string  `json:"version"`
		VectorString string  `json:"vectorString"`
		BaseScore    float64 `json:"baseScore"`
		BaseSeverity string  `json:"baseSeverity"`
	} `json:"cvssData"`
	BaseSeverity string `json:"baseSeverity"`
}

// cvss e' la metrica scelta per una CVE.
type cvss struct {
	Versione  string
	Vettore   string
	Punteggio float64
	Gravita   string // minuscola: critical, high, medium, low, none
}

// sceltaCVSS segue l'ordine v3.1, v3.0, v4.0, v2; in ciascuna preferisce la
// valutazione Primary (di NVD) a quelle Secondary dei CNA.
func (c cveNVD) sceltaCVSS() (cvss, bool) {
	for _, lista := range [][]metricaNVD{c.Metrics.V31, c.Metrics.V30, c.Metrics.V40, c.Metrics.V2} {
		if len(lista) == 0 {
			continue
		}
		m := lista[0]
		for _, x := range lista {
			if strings.EqualFold(x.Type, "Primary") {
				m = x
				break
			}
		}
		g := m.CvssData.BaseSeverity
		if g == "" {
			g = m.BaseSeverity
		}
		if g == "" {
			g = gravitaDaPunteggio(m.CvssData.BaseScore)
		}
		return cvss{Versione: m.CvssData.Version, Vettore: m.CvssData.VectorString, Punteggio: m.CvssData.BaseScore, Gravita: strings.ToLower(g)}, true
	}
	return cvss{}, false
}

// gravitaDaPunteggio applica le fasce del CVSS v3.
func gravitaDaPunteggio(p float64) string {
	switch {
	case p >= 9:
		return "critical"
	case p >= 7:
		return "high"
	case p >= 4:
		return "medium"
	case p > 0:
		return "low"
	}
	return "none"
}

func (c cveNVD) descrizione() string {
	for _, d := range c.Descriptions {
		if d.Lang == "en" {
			return d.Value
		}
	}
	if len(c.Descriptions) > 0 {
		return c.Descriptions[0].Value
	}
	return ""
}

func (c cveNVD) cwe() []string {
	var out []string
	for _, w := range c.Weaknesses {
		for _, d := range w.Description {
			if strings.HasPrefix(d.Value, "CWE-") && !contiene(out, d.Value) {
				out = append(out, d.Value)
			}
		}
	}
	return out
}

func contiene(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}
