// aggiorna rigenera lo snapshot embedded di cloudranges scaricando gli elenchi
// dalle fonti ufficiali. Si lancia dalla directory della libreria:
//
//	cd plugins/cloudranges && go generate
//
// Se una fonte non risponde lo snapshot NON viene riscritto: uno snapshot
// parziale lascerebbe un provider senza ripiego. Di Azure tiene solo i tag
// regionali AzureCloud.<regione>, che coprono tutti gli IP pubblici e
// tengono il file piccolo.
package main

import (
	"context"
	"fmt"
	"os"
	"time"

	"go-va-continous-scanner/plugins/cloudranges"
)

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	iv := map[string][]cloudranges.Intervallo{}
	versioni := map[string]string{}
	for _, p := range cloudranges.Tutti {
		lista, versione, err := cloudranges.Scarica(ctx, p)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", p, err)
			os.Exit(1)
		}
		if p == cloudranges.Azure {
			var regionali []cloudranges.Intervallo
			for _, x := range lista {
				if x.Servizio == "AzureCloud" && x.Regione != "" {
					regionali = append(regionali, x)
				}
			}
			lista = regionali
		}
		iv[p], versioni[p] = lista, versione
		fmt.Printf("%-10s %6d prefissi, versione %q\n", p, len(lista), versione)
	}
	gz, err := cloudranges.ScriviSnapshot(iv, versioni, time.Now())
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := os.WriteFile("snapshot.tsv.gz", gz, 0o644); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Printf("snapshot.tsv.gz: %d KiB\n", len(gz)>>10)
}
