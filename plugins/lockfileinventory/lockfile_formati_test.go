package main

import (
	"go-va-continous-scanner/plugins/lockfilekit"
	"sort"
	"strings"
	"testing"
)

func TestFormati(t *testing.T) {
	if len(fixture) != 13 || len(atteso) != 13 {
		t.Fatal("una fixture per formato")
	}
	for nome, testo := range fixture {
		formato := lockfilekit.FormatoDaNome(nome)
		if formato == "" {
			t.Errorf("%s: formato non riconosciuto dal nome", nome)
			continue
		}
		if f := lockfilekit.FormatoDaContenuto([]byte(testo)); f != formato {
			t.Errorf("%s: dal contenuto %q, atteso %q", nome, f, formato)
		}
		dip, err := lockfilekit.Interpreta(formato, []byte(testo))
		if err != nil {
			t.Errorf("%s: %v", nome, err)
			continue
		}
		var risolte []string
		non := 0
		for _, d := range dip {
			if d.NonRisolta != "" {
				non++
				continue
			}
			v := d.Versione
			if formato == lockfilekit.FmtGoMod {
				v = strings.TrimPrefix(v, "v")
			}
			risolte = append(risolte, d.Nome+"@"+v)
		}
		sort.Strings(risolte)
		a := atteso[nome]
		if strings.Join(risolte, ",") != strings.Join(a.risolte, ",") || non != a.nonRisolte {
			t.Errorf("%s: %v (%d non risolte), atteso %v (%d)", nome, risolte, non, a.risolte, a.nonRisolte)
		}
	}
}

func TestPurl(t *testing.T) {
	for _, c := range []struct{ eco, nome, ver, purl string }{
		{"npm", "@babel/core", "7.20.0", "pkg:npm/%40babel/core@7.20.0"},
		{"Go", "github.com/gorilla/mux", "1.8.0", "pkg:golang/github.com/gorilla/mux@v1.8.0"},
		{"Maven", "org.springframework:spring-core", "5.3.20", "pkg:maven/org.springframework/spring-core@5.3.20"},
		{"Packagist", "symfony/http-kernel", "5.4.20", "pkg:composer/symfony/http-kernel@5.4.20"},
		{"PyPI", "django", "3.2.0", "pkg:pypi/django@3.2.0"},
		{"NuGet", "Newtonsoft.Json", "13.0.1", "pkg:nuget/Newtonsoft.Json@13.0.1"},
	} {
		if p := lockfilekit.Purl(c.eco, c.nome, c.ver); p != c.purl {
			t.Errorf("%s %s: %q, atteso %q", c.eco, c.nome, p, c.purl)
		}
	}
}
