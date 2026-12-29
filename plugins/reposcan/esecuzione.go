package main

import (
	"context"
	"encoding/json"
	"fmt"
	"go-va-continous-scanner/plugincontract"
	"os"
	"path/filepath"
)

// --- esecuzione ---

// Esito e' cio' che i controlli producono, prima dei tetti.
type Esito struct {
	Finding  []plugincontract.Finding
	Righe    []map[string]any
	Scartati int
}

func (e *Esito) aggiungi(f plugincontract.Finding, riga map[string]any, visti map[string]bool) {
	if !f.Normalize() {
		e.Scartati++
		return
	}
	if visti[f.Key+"\x00"+f.Kind] {
		return
	}
	visti[f.Key+"\x00"+f.Kind] = true
	e.Finding = append(e.Finding, f)
	e.Righe = append(e.Righe, riga)
}

func (repoScan) Execute(ctx context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	imp, err := leggiConfig(in.Config)
	if err != nil {
		return plugincontract.Output{}, err
	}
	repo, err := risolviRepo(imp, in.Data)
	if err != nil {
		return plugincontract.Output{}, err
	}
	asset := imp.Asset
	if asset == "" {
		asset = repo.Asset()
	}
	utente, segretoToken, err := token(imp, repo.URL.Host)
	if err != nil {
		return plugincontract.Output{}, err
	}
	// opengrep si cerca prima di scaricare: senza, il SAST chiesto non si fa.
	if imp.SAST {
		if _, err := cercaComando("opengrep"); err != nil {
			return plugincontract.Output{}, fmt.Errorf("sast richiesto ma opengrep non e' nel rootfs del plugin: ricostruisci l'immagine con --build-arg OPENGREP=1 o togli sast")
		}
		if imp.DirRegole != "" {
			if err := verificaDirRegole(imp.DirRegole); err != nil {
				return plugincontract.Output{}, err
			}
		}
	}
	ctx, cancel := context.WithTimeout(ctx, imp.timeout)
	defer cancel()

	// Cartella per run, 0700: il clone, i file materializzati, le regole.
	dir, err := os.MkdirTemp("", "repo-scan-*")
	if err != nil {
		return plugincontract.Output{}, fmt.Errorf("cartella di lavoro non creata: %w", err)
	}
	defer os.RemoveAll(dir)
	if err := os.Chmod(dir, 0o700); err != nil {
		return plugincontract.Output{}, err
	}
	segretiNoti := []string{segretoToken}

	if err := verificaHost(ctx, repo.Host); err != nil {
		return plugincontract.Output{}, err
	}
	r, err := clona(ctx, opzioniClone{
		URL: repo.URL.String(), Dir: filepath.Join(dir, "git"), Branch: imp.Branch, Tag: imp.Tag,
		Profondita: imp.Storia, MaxByte: int64(imp.MaxScaricoMB) << 20, Utente: utente, Token: segretoToken,
	})
	if err != nil {
		if ctx.Err() != nil {
			return plugincontract.Output{}, fmt.Errorf("clone di %s interrotto dopo %s: alza timeout_ms o abbassa history_depth", repo.Asset(), imp.timeout)
		}
		return plugincontract.Output{}, fmt.Errorf("clone di %s non riuscito: %s", repo.Asset(), oscura(err.Error(), segretiNoti))
	}
	mat, err := Materializza(ctx, r, filepath.Join(dir, "files"), opzioniMat{
		Storia: storiaPerSegreti(imp), MaxFile: imp.MaxFile, MaxByteFile: int64(imp.MaxFileKB) << 10,
		Esclusioni: imp.Esclusioni, Soppressioni: imp.Soppressioni, Pacchetti: imp.pacchetti,
	})
	if err != nil {
		return plugincontract.Output{}, err
	}

	var es Esito
	visti := map[string]bool{}
	avvisi := append([]string(nil), mat.Avvisi...)
	completo := true
	controlli := map[string]string{"secrets": "off", "sast": "off", "packages": "off"}

	if imp.segreti {
		segr, err := cercaSegreti(ctx, dir, mat, imp, asset)
		switch {
		case err != nil && ctx.Err() != nil:
			return plugincontract.Output{}, fmt.Errorf("Betterleaks interrotto dopo %s: alza timeout_ms o abbassa history_depth", imp.timeout)
		case err != nil:
			// Senza il controllo dei segreti i finding code-secret aperti non
			// vanno risolti: niente uscita findings, il resto prosegue.
			completo = false
			controlli["secrets"] = "failed"
			avvisi = append(avvisi, "segreti non controllati: "+oscura(err.Error(), segretiNoti))
		default:
			controlli["secrets"] = "done"
			for i, f := range segr.Finding {
				if f.Severity.Rank() >= imp.soglia {
					es.aggiungi(f, segr.Righe[i], visti)
				}
			}
			es.Scartati += segr.Scartati
		}
	}
	if imp.SAST {
		sa, nErr, err := eseguiSAST(ctx, dir, mat, imp, asset)
		switch {
		case err != nil && ctx.Err() != nil:
			return plugincontract.Output{}, fmt.Errorf("opengrep interrotto dopo %s: alza timeout_ms o restringi con exclude_paths", imp.timeout)
		case err != nil:
			completo = false
			controlli["sast"] = "failed"
			avvisi = append(avvisi, "SAST non eseguito: "+oscura(err.Error(), segretiNoti))
		default:
			controlli["sast"] = "done"
			if nErr > 0 {
				avvisi = append(avvisi, fmt.Sprintf("opengrep ha segnalato %d errori non bloccanti (file non interpretati o oltre i tempi)", nErr))
			}
			for i, f := range sa.Finding {
				if f.Severity.Rank() >= imp.soglia {
					es.aggiungi(f, sa.Righe[i], visti)
				}
			}
			es.Scartati += sa.Scartati
		}
	}
	var pk map[string]any
	nPacchetti := 0
	if imp.pacchetti {
		var avv []string
		pk, nPacchetti, avv, err = inventario(mat, imp, asset)
		if err != nil {
			return plugincontract.Output{}, err
		}
		avvisi = append(avvisi, avv...)
		controlli["packages"] = "done"
	}

	ordina(&es)
	if es.Scartati > 0 {
		avvisi = append(avvisi, fmt.Sprintf("%d risultati scartati perche' senza regola o file validi", es.Scartati))
	}
	if len(es.Finding) > imp.MaxFinding {
		completo = false
		avvisi = append(avvisi, fmt.Sprintf("%d finding oltre max_findings (%d): uscita findings non emessa, restringi con min_severity o exclude_paths", len(es.Finding), imp.MaxFinding))
		es.Righe = es.Righe[:imp.MaxFinding]
	}
	// Solo i pacchetti, senza segreti ne' SAST: nessun controllo che produca
	// finding, quindi nessuna uscita findings (che risolverebbe quelli di un
	// run precedente con una config diversa).
	if !imp.segreti && !imp.SAST {
		completo = false
	}
	conteggi := map[string]int{}
	perKind := map[string]int{}
	for _, f := range es.Finding {
		conteggi[string(f.Severity)]++
		perKind[f.Kind]++
	}
	sommario := map[string]any{
		"source": repo.Asset(), "asset": asset, "commit": mat.Commit, "history_commits": mat.CommitStoria,
		"files": mat.File, "versions": mat.Versioni, "skipped": mat.Saltati, "checks": controlli,
		"findings": len(es.Finding), "by_severity": conteggi, "by_kind": perKind, "packages": nPacchetti,
		"findings_emitted": completo, "suppressions_honored": imp.Soppressioni, "warnings": avvisi,
	}
	if imp.Branch != "" {
		sommario["branch"] = imp.Branch
	}
	if imp.Tag != "" {
		sommario["tag"] = imp.Tag
	}
	dati := map[string]any{"result": sommario, "issues": es.Righe}
	if pk != nil {
		dati["packages"] = pk
	}
	if completo {
		dati[plugincontract.FindingsPort] = plugincontract.FindingsData(es.Finding)
	}
	render, _ := json.Marshal(map[string]any{"rows": es.Righe})
	return plugincontract.Output{Data: dati, Render: render}, nil
}
