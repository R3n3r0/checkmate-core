// Package serve contiene l'helper che un plugin usa per girare come processo
// isolato. Il plugin, nel suo func main(), chiama serve.Serve(impl): l'host
// lo lancia come subprocess e comunica via stdio con il protocollo definito in
// plugincontract (WireRequest/WireResponse).
//
// Lo stesso plugin può ANCHE essere compilato come libreria .so (esportando la
// variabile Plugin); in quel caso main()/Serve non vengono usati e l'host
// invoca l'interfaccia direttamente in-process.
//
// Serve applica gli ambiti autorizzati dell'esecuzione (Input.NetScope) a
// plugins/netguard, e lo dice all'host nell'handshake (Handshake.NetScope).
// Un .so non li riceve: gira nel processo dell'host, dove un ambito del
// processo varrebbe per tutte le esecuzioni insieme.
package serve

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/netguard"
)

// Serve avvia il loop stdio: legge una WireRequest per riga da stdin, invoca il
// plugin e scrive una WireResponse per riga su stdout. Blocca finché stdin non
// viene chiuso (l'host termina il processo) e non ritorna mai in condizioni
// normali.
//
// REGOLA FONDAMENTALE: stdout è riservato al protocollo. Il plugin NON deve
// scrivere altro su stdout: per log/diagnostica usare stderr (os.Stderr).
func Serve(p plugincontract.Plugin) {
	out := bufio.NewWriter(os.Stdout)

	// Handshake: prima riga, così l'host verifica compatibilità e si sincronizza.
	writeLine(out, plugincontract.Handshake{
		Magic:      plugincontract.HandshakeMagic,
		APIVersion: plugincontract.APIVersion,
		NetScope:   true,
	})

	scanner := bufio.NewScanner(os.Stdin)
	// I payload possono superare il buffer di default (64KB): alziamo il limite.
	scanner.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)

	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}
		var req plugincontract.WireRequest
		if err := json.Unmarshal(line, &req); err != nil {
			writeLine(out, errResponse(fmt.Sprintf("richiesta non valida: %v", err)))
			continue
		}
		writeLine(out, handle(p, req))
	}
}

func handle(p plugincontract.Plugin, req plugincontract.WireRequest) (resp plugincontract.WireResponse) {
	// Un panic del plugin non deve uccidere il processo a metà di una richiesta:
	// lo convertiamo in un errore applicativo.
	defer func() {
		if r := recover(); r != nil {
			resp = errResponse(fmt.Sprintf("panic nel plugin: %v", r))
		}
	}()

	switch req.Method {
	case plugincontract.MethodManifest:
		m := p.Manifest()
		return plugincontract.WireResponse{OK: true, Manifest: &m}
	case plugincontract.MethodExecute:
		in := plugincontract.Input{}
		if req.Input != nil {
			in = *req.Input
		}
		// Gli ambiti dell'esecuzione valgono per netguard finché dura la
		// chiamata: il processo ne serve una alla volta. Senza NetScope
		// l'ambito si toglie, anche se la chiamata prima ne aveva uno.
		defer netguard.UsaAmbito(ambitoDi(in.NetScope))()
		out, err := p.Execute(context.Background(), in)
		if err != nil {
			return errResponse(err.Error())
		}
		return plugincontract.WireResponse{OK: true, Output: &out}
	default:
		return errResponse(fmt.Sprintf("metodo sconosciuto: %q", req.Method))
	}
}

// ambitoDi è l'ambito di netguard per NetScope, nil senza.
func ambitoDi(s *plugincontract.NetScope) *netguard.Ambito {
	if s == nil {
		return nil
	}
	a := netguard.NuovoAmbito(s.Targets, s.Mode)
	if sc := a.Scartate(); len(sc) > 0 {
		fmt.Fprintf(os.Stderr, "netguard: %d voci degli ambiti autorizzati non lette, ignorate (l'ambito si restringe)\n", len(sc))
	}
	return a
}

func errResponse(msg string) plugincontract.WireResponse {
	return plugincontract.WireResponse{OK: false, Error: msg}
}

func writeLine(w *bufio.Writer, v interface{}) {
	b, err := json.Marshal(v)
	if err != nil {
		// Ultima spiaggia: segnala su stderr, non su stdout.
		fmt.Fprintf(os.Stderr, "plugin: marshal risposta fallito: %v\n", err)
		return
	}
	w.Write(b)
	w.WriteByte('\n')
	w.Flush()
}
