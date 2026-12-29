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

	"go-va-continous-scanner/plugins/consegna"
)

// --- GitLab ---

type gitlab struct{ *client }

func (g *gitlab) progetto() string { return "/projects/" + neturl.PathEscape(g.imp.Repo) }

func (g *gitlab) RamoDefault(ctx context.Context) (string, error) {
	r, err := g.chiama(ctx, g.idempotente, http.MethodGet, g.progetto(), "lettura del progetto", nil)
	if err != nil {
		return "", err
	}
	var a struct {
		Default string `json:"default_branch"`
	}
	if json.Unmarshal(r.Corpo, &a) != nil || !ramoSicuro(a.Default) {
		return "", fmt.Errorf("lettura del progetto: branch di default non valido")
	}
	return a.Default, nil
}

func (g *gitlab) LeggiFile(ctx context.Context, ramo, percorso string) (FileRemoto, error) {
	r, err := g.chiama(ctx, g.lettura, http.MethodGet, g.progetto()+"/repository/files/"+neturl.PathEscape(percorso)+"?ref="+neturl.QueryEscape(ramo), "lettura di "+percorso, nil)
	if err != nil {
		return FileRemoto{}, err
	}
	var a struct {
		Encoding     string `json:"encoding"`
		Content      string `json:"content"`
		Size         int64  `json:"size"`
		LastCommitID string `json:"last_commit_id"`
	}
	if json.Unmarshal(r.Corpo, &a) != nil || a.Encoding != "base64" {
		return FileRemoto{}, fmt.Errorf("lettura di %s: risposta non valida", percorso)
	}
	if a.Size > maxFileManifest {
		return FileRemoto{}, fmt.Errorf("lettura di %s: file oltre %d MiB", percorso, maxFileManifest>>20)
	}
	b, err := base64.StdEncoding.DecodeString(a.Content)
	if err != nil || a.LastCommitID == "" {
		return FileRemoto{}, fmt.Errorf("lettura di %s: contenuto non valido", percorso)
	}
	return FileRemoto{Contenuto: b, Rif: a.LastCommitID}, nil
}

func (g *gitlab) EsisteRamo(ctx context.Context, ramo string) (bool, error) {
	_, err := g.chiama(ctx, g.idempotente, http.MethodGet, g.progetto()+"/repository/branches/"+neturl.PathEscape(ramo), "controllo del branch "+ramo, nil)
	if errors.Is(err, errNonTrovato) {
		return false, nil
	}
	return err == nil, err
}

func (g *gitlab) ApriPR(ctx context.Context, p RichiestaPR) (int, string, error) {
	// Il commit crea il branch da start_branch: un'operazione sola.
	if _, err := g.chiama(ctx, g.scrittura, http.MethodPost, g.progetto()+"/repository/commits", "commit su "+p.Percorso,
		map[string]any{
			"branch": p.Ramo, "start_branch": p.Base, "commit_message": p.Messaggio,
			"actions": []map[string]any{{
				"action": "update", "file_path": p.Percorso, "encoding": "base64",
				"content": base64.StdEncoding.EncodeToString(p.Contenuto), "last_commit_id": p.Rif,
			}},
		}); err != nil {
		return 0, "", err
	}
	corpo := map[string]any{
		"source_branch": p.Ramo, "target_branch": p.Base, "title": "Draft: " + p.Titolo,
		"description": p.Corpo, "remove_source_branch": true,
	}
	if len(p.Etichette) > 0 {
		corpo["labels"] = strings.Join(p.Etichette, ",")
	}
	r, err := g.chiama(ctx, g.scrittura, http.MethodPost, g.progetto()+"/merge_requests", "apertura della merge request", corpo)
	if err != nil {
		_, _ = g.chiama(context.WithoutCancel(ctx), g.scrittura, http.MethodDelete, g.progetto()+"/repository/branches/"+neturl.PathEscape(p.Ramo), "rimozione del branch "+p.Ramo, nil)
		return 0, "", err
	}
	var mr struct {
		IID    int    `json:"iid"`
		WebURL string `json:"web_url"`
	}
	if json.Unmarshal(r.Corpo, &mr) != nil || mr.IID <= 0 {
		return 0, "", fmt.Errorf("apertura della merge request: risposta senza un numero valido")
	}
	return mr.IID, urlSicura(mr.WebURL), nil
}

// urlSicura riporta la URL della PR solo se e' https pulita: arriva dal
// server ed e' comunque solo un dato.
func urlSicura(u string) string {
	if consegna.LinkSicuro(u) && strings.HasPrefix(u, "https://") && len(u) < 512 {
		return u
	}
	return ""
}
