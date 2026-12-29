package main

import (
	"context"
	"regexp"
	"strings"
)

// --- Red Hat --------------------------------------------------------------

type ramoCSAF struct {
	Rami     []ramoCSAF `json:"branches"`
	Prodotto *struct {
		ID     string `json:"product_id"`
		Helper struct {
			CPE string `json:"cpe"`
		} `json:"product_identification_helper"`
	} `json:"product"`
}

type vexRedHat struct {
	Albero struct {
		Rami      []ramoCSAF `json:"branches"`
		Relazioni []struct {
			Nome struct {
				ID string `json:"product_id"`
			} `json:"full_product_name"`
			Componente string `json:"product_reference"`
			Piattaf    string `json:"relates_to_product_reference"`
		} `json:"relationships"`
	} `json:"product_tree"`
	Vulnerabilita []struct {
		CVE   string `json:"cve"`
		Stato struct {
			Corretti   []string `json:"fixed"`
			Affetti    []string `json:"known_affected"`
			NonAffetti []string `json:"known_not_affected"`
			InAnalisi  []string `json:"under_investigation"`
		} `json:"product_status"`
		Rimedi []struct {
			Categoria string   `json:"category"`
			Prodotti  []string `json:"product_ids"`
		} `json:"remediations"`
	} `json:"vulnerabilities"`
}

var (
	// regexCPERedHat: cpe:/o:redhat:enterprise_linux:9::baseos,
	// cpe:/a:redhat:rhel_eus:9.2::appstream.
	regexCPERedHat = regexp.MustCompile(`^cpe:/[aoh]:redhat:(enterprise_linux|rhel_[a-z0-9_]+):(\d+)`)
	// Ripiego sul nome della piattaforma quando manca il CPE:
	// red_hat_enterprise_linux_9, AppStream-9.4.0.Z.MAIN, 7Server-ELS.
	regexPiattaforma = []*regexp.Regexp{
		regexp.MustCompile(`^red_hat_enterprise_linux_(\d+)$`),
		regexp.MustCompile(`^(?:AppStream|BaseOS|CRB|SAP|SAPHANA|NFV|RT|HighAvailability|ResilientStorage|Supplementary)-(\d+)\.`),
		regexp.MustCompile(`^(\d+)(?:Server|Client|Workstation|ComputeNode)(?:-|$)`),
	}
	// regexNEVRA: nome-epoca:versione-release[.arch]; il nome di un modulo
	// ha davanti "modulo:stream:...:".
	regexNEVRA = regexp.MustCompile(`^(.+)-(\d+):([^-:]+)-([^-:]+?)(?:\.(src|noarch|x86_64|aarch64|ppc64le|s390x|i686|i386))?$`)
	regexNome  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]*$`)
)

// RedHat legge il VEX CSAF di una CVE: <base>/<anno>/cve-<anno>-<n>.json.
func (c *Client) RedHat(ctx context.Context, base, cve string) (DatiCVE, error) {
	anno := cve[4:8]
	b, err := c.get(ctx, base+"/"+anno+"/"+strings.ToLower(cve)+".json", maxRecordRedHat)
	if err != nil {
		return DatiCVE{}, err
	}
	if b == nil {
		return DatiCVE{Letto: adesso().Unix()}, nil
	}
	return LeggiVEXRedHat(b)
}

func visitaRami(rs []ramoCSAF, out map[string]string, prof int) {
	if prof > 8 {
		return
	}
	for _, r := range rs {
		if r.Prodotto != nil && r.Prodotto.ID != "" && r.Prodotto.Helper.CPE != "" {
			out[r.Prodotto.ID] = r.Prodotto.Helper.CPE
		}
		visitaRami(r.Rami, out, prof+1)
	}
}

// maggioreRedHat ricava la major di RHEL della piattaforma, dal CPE o dal
// nome. Le piattaforme che non sono RHEL (OpenShift, Satellite...) non hanno
// major e si ignorano.
func maggioreRedHat(piattaforma, cpe string) string {
	if m := regexCPERedHat.FindStringSubmatch(cpe); m != nil {
		return m[2]
	}
	if cpe != "" {
		return ""
	}
	for _, re := range regexPiattaforma {
		if m := re.FindStringSubmatch(piattaforma); m != nil {
			return m[1]
		}
	}
	return ""
}

// componenteRedHat ritorna nome ed EVR del componente ("openssh",
// "0:8.7p1-38.el9_4.1"); senza versione l'EVR e' vuoto.
func componenteRedHat(c string) (string, string) {
	if m := regexNEVRA.FindStringSubmatch(c); m != nil {
		nome := m[1]
		if i := strings.LastIndexByte(nome, ':'); i >= 0 {
			nome = nome[i+1:]
		}
		return nome, m[2] + ":" + m[3] + "-" + m[4]
	}
	if i := strings.LastIndexByte(c, ':'); i >= 0 {
		c = c[i+1:]
	}
	return c, ""
}
