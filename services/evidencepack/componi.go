package evidencepack

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"
)

// componi scrive i file, il manifest con gli SHA-256, la firma e lo ZIP.
func (e *Executor) componi(d *dati) (*pacchetto, error) {
	pub, err := e.Firma.Pubblica()
	if err != nil {
		return nil, err
	}
	type file struct {
		nome  string
		corpo []byte
	}
	csvs := []file{
		{fileControlli, csvControlli(d)},
		{fileAperti, csvFinding(d, d.aperti, false)},
		{fileRisolti, csvFinding(d, d.risolti, false)},
		{fileAccettati, csvFinding(d, d.accettati, true)},
		{fileSLA, csvSLA(d)},
		{fileRun, csvRun(d)},
		{fileCopertura, csvCopertura(d)},
	}
	// Il PDF riporta gli SHA-256 dei CSV: si calcolano prima.
	var voci []voceFile
	for _, f := range csvs {
		voci = append(voci, voce(f.nome, f.corpo))
	}
	pdf, err := scriviPDF(d, voci, pub.KeyID)
	if err != nil {
		return nil, fmt.Errorf("composizione del PDF di sintesi fallita: %w", err)
	}
	leggimi := []byte(testoLeggimi(d, pub.KeyID))
	tutti := append([]file{{fileLeggimi, leggimi}, {fileSintesi, pdf}}, csvs...)
	voci = voci[:0]
	for _, f := range tutti {
		voci = append(voci, voce(f.nome, f.corpo))
	}

	ws := d.imp.workflow
	if ws == nil {
		ws = []uint{}
	}
	man := manifestPacchetto{
		Format: FormatoManifest, Title: d.imp.titolo, Framework: d.framework.Name, FrameworkID: d.imp.framework,
		GeneratedAt: d.generato.Format(time.RFC3339), PeriodFrom: d.da.Format(time.RFC3339), PeriodTo: d.a.Format(time.RFC3339),
		Scope: scopeJSON{WorkflowIDs: ws, Tag: d.imp.tag}, Files: voci,
		Signature:  firmaJSON{Algorithm: "ed25519", KeyID: pub.KeyID, File: fileFirma},
		Disclaimer: avvertenza,
	}
	manJSON, err := json.MarshalIndent(man, "", "  ")
	if err != nil {
		return nil, err
	}
	manJSON = append(manJSON, '\n')
	firma, err := e.Firma.Firma(manJSON)
	if err != nil {
		return nil, err
	}
	tutti = append(tutti, file{fileManifest, manJSON}, file{fileFirma, firma})

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, f := range tutti {
		// La data dei file è quella della generazione: lo stesso contenuto
		// dà lo stesso ZIP.
		w, err := zw.CreateHeader(&zip.FileHeader{Name: f.nome, Method: zip.Deflate, Modified: d.generato})
		if err != nil {
			return nil, err
		}
		if _, err := w.Write(f.corpo); err != nil {
			return nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	h := sha256.Sum256(manJSON)
	return &pacchetto{
		nome:        fmt.Sprintf("evidence-pack-%s-%s.zip", d.imp.framework, d.generato.Format("2006-01-02")),
		zip:         buf.Bytes(),
		file:        voci,
		manifestSHA: hex.EncodeToString(h[:]),
		keyID:       pub.KeyID,
	}, nil
}

func voce(nome string, corpo []byte) voceFile {
	h := sha256.Sum256(corpo)
	return voceFile{Name: nome, SHA256: hex.EncodeToString(h[:]), Size: len(corpo)}
}
