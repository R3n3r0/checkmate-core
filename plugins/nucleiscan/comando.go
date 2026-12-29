package main

import (
	"path"
	"strconv"
	"strings"
)

// Argomenti costruisce la riga di comando. Tutto cio' che vi finisce e' una
// costante o un valore validato da Valida e Bersaglio.
//
// nuclei non ha argomenti posizionali: il bersaglio va in -target. Si usa la
// forma "-target=<valore>", con l'uguale, cosi' che il valore non possa
// essere letto come un'opzione nemmeno se la validazione un giorno lasciasse
// passare un "-" iniziale.
func Argomenti(imp impostazioni, b bersaglio, bloccoStretto bool) []string {
	template := []string{dirTemplate}
	if len(imp.template) > 0 {
		template = template[:0]
		for _, t := range imp.template {
			template = append(template, path.Join(dirTemplate, t))
		}
	}
	args := []string{
		"-target=" + b.perNuclei,
		"-templates=" + strings.Join(template, ","),
		"-jsonl", "-silent", "-no-color",
		// Niente OAST: interactsh manderebbe al server di ProjectDiscovery (o a
		// uno configurato) le interazioni del bersaglio.
		"-no-interactsh",
		// Niente download: i template sono quelli del rootfs, aggiornati
		// dall'operatore, e il binario non si aggiorna da se'.
		"-disable-update-check",
		// Richieste e risposte non servono ai finding e gonfierebbero l'output.
		"-omit-raw",
		"-exclude-type=" + strings.Join(protocolliEsclusi, ","),
		"-exclude-tags=" + strings.Join(append(append([]string{}, esclusioniFisse...), imp.escludiTag...), ","),
		"-rate-limit=" + strconv.Itoa(imp.rateLimit),
		"-concurrency=" + strconv.Itoa(imp.concorrenza),
		"-timeout=" + strconv.Itoa(imp.timeoutReq),
		"-retries=" + strconv.Itoa(imp.ritentativi),
	}
	if len(imp.tags) > 0 {
		args = append(args, "-tags="+strings.Join(imp.tags, ","))
	}
	if len(imp.severities) > 0 {
		args = append(args, "-severity="+strings.Join(imp.severities, ","))
	}
	if len(imp.ids) > 0 {
		args = append(args, "-template-id="+strings.Join(imp.ids, ","))
	}
	if len(imp.escludiID) > 0 {
		args = append(args, "-exclude-id="+strings.Join(imp.escludiID, ","))
	}
	if !imp.seguiRedirct {
		args = append(args, "-disable-redirects")
	}
	// Con il blocco stretto di netguard anche nuclei deve restare fuori da
	// loopback e reti private.
	if bloccoStretto {
		args = append(args, "-restrict-local-network-access")
	}
	return args
}
