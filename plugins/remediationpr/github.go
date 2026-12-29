package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	neturl "net/url"
	"strings"
)

// --- GitHub ---

type github struct{ *client }

func (g *github) repo() string {
	o, r, _ := strings.Cut(g.imp.Repo, "/")
	return "/repos/" + neturl.PathEscape(o) + "/" + neturl.PathEscape(r)
}

func (g *github) RamoDefault(ctx context.Context) (string, error) {
	r, err := g.chiama(ctx, g.idempotente, http.MethodGet, g.repo(), "lettura del repository", nil)
	if err != nil {
		return "", err
	}
	var a struct {
		Default string `json:"default_branch"`
	}
	if json.Unmarshal(r.Corpo, &a) != nil || !ramoSicuro(a.Default) {
		return "", fmt.Errorf("lettura del repository: branch di default non valido")
	}
	return a.Default, nil
}

func (g *github) LeggiFile(ctx context.Context, ramo, percorso string) (FileRemoto, error) {
	r, err := g.chiama(ctx, g.lettura, http.MethodGet, g.repo()+"/contents/"+segmenti(percorso)+"?ref="+neturl.QueryEscape(ramo), "lettura di "+percorso, nil)
	if err != nil {
		return FileRemoto{}, err
	}
	var a struct {
		Type     string `json:"type"`
		Encoding string `json:"encoding"`
		Content  string `json:"content"`
		SHA      string `json:"sha"`
		Size     int64  `json:"size"`
	}
	if json.Unmarshal(r.Corpo, &a) != nil || a.Type != "file" {
		return FileRemoto{}, fmt.Errorf("lettura di %s: non e' un file", percorso)
	}
	if a.Encoding != "base64" || a.Size > maxFileManifest {
		return FileRemoto{}, fmt.Errorf("lettura di %s: file oltre %d MiB", percorso, maxFileManifest>>20)
	}
	b, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(a.Content, "\n", ""))
	if err != nil || a.SHA == "" {
		return FileRemoto{}, fmt.Errorf("lettura di %s: contenuto non valido", percorso)
	}
	return FileRemoto{Contenuto: b, Rif: a.SHA}, nil
}

func (g *github) EsisteRamo(ctx context.Context, ramo string) (bool, error) {
	_, err := g.chiama(ctx, g.idempotente, http.MethodGet, g.repo()+"/git/ref/heads/"+segmenti(ramo), "controllo del branch "+ramo, nil)
	if errors.Is(err, errNonTrovato) {
		return false, nil
	}
	return err == nil, err
}

func (g *github) ApriPR(ctx context.Context, p RichiestaPR) (int, string, error) {
	r, err := g.chiama(ctx, g.idempotente, http.MethodGet, g.repo()+"/git/ref/heads/"+segmenti(p.Base), "lettura del branch "+p.Base, nil)
	if err != nil {
		return 0, "", err
	}
	var ref struct {
		Object struct {
			SHA string `json:"sha"`
		} `json:"object"`
	}
	if json.Unmarshal(r.Corpo, &ref) != nil || ref.Object.SHA == "" {
		return 0, "", fmt.Errorf("lettura del branch %s: risposta senza commit", p.Base)
	}
	if _, err := g.chiama(ctx, g.scrittura, http.MethodPost, g.repo()+"/git/refs", "creazione del branch "+p.Ramo,
		map[string]any{"ref": "refs/heads/" + p.Ramo, "sha": ref.Object.SHA}); err != nil {
		return 0, "", err
	}
	// Da qui un errore lascerebbe un branch orfano, che al run dopo
	// bloccherebbe la PR (il branch esiste): si prova a toglierlo.
	pulisci := func() {
		_, _ = g.chiama(context.WithoutCancel(ctx), g.scrittura, http.MethodDelete, g.repo()+"/git/refs/heads/"+segmenti(p.Ramo), "rimozione del branch "+p.Ramo, nil)
	}
	if _, err := g.chiama(ctx, g.scrittura, http.MethodPut, g.repo()+"/contents/"+segmenti(p.Percorso), "commit su "+p.Percorso,
		map[string]any{"message": p.Messaggio, "content": base64.StdEncoding.EncodeToString(p.Contenuto), "sha": p.Rif, "branch": p.Ramo}); err != nil {
		pulisci()
		return 0, "", err
	}
	r, err = g.chiama(ctx, g.scrittura, http.MethodPost, g.repo()+"/pulls", "apertura della pull request",
		map[string]any{"title": p.Titolo, "head": p.Ramo, "base": p.Base, "body": p.Corpo, "draft": true, "maintainer_can_modify": true})
	if err != nil {
		pulisci()
		return 0, "", err
	}
	var pr struct {
		Number  int    `json:"number"`
		HTMLURL string `json:"html_url"`
	}
	if json.Unmarshal(r.Corpo, &pr) != nil || pr.Number <= 0 {
		return 0, "", fmt.Errorf("apertura della pull request: risposta senza un numero valido")
	}
	if len(p.Etichette) > 0 {
		// Le etichette sono un di piu': un errore qui non annulla la PR.
		_, _ = g.chiama(ctx, g.scrittura, http.MethodPost, fmt.Sprintf("%s/issues/%d/labels", g.repo(), pr.Number), "etichette della pull request",
			map[string]any{"labels": p.Etichette})
	}
	return pr.Number, urlSicura(pr.HTMLURL), nil
}
