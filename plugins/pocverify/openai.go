package main

// Client per un endpoint OpenAI-compatibile. La chiave viene mandata solo se
// l'endpoint è quello scelto dall'operatore (chiaveOpenAIPer); la connessione
// passa da netguard.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"

	"go-va-continous-scanner/plugins/netguard"
)

func chiediOpenAI(ctx context.Context, p parametri, system, user string) ([]Scelta, string, error) {
	base := p.BaseURL
	if base == "" {
		base = os.Getenv("OPENAI_BASE_URL")
	}
	if base == "" {
		base = "https://api.openai.com/v1"
	}
	modello := p.Model
	if modello == "" {
		modello = modelloOpenAI
	}
	corpo, _ := json.Marshal(map[string]any{
		"model": modello, "temperature": 0, "max_tokens": tokenRisposta,
		"messages": []map[string]string{{"role": "system", "content": system}, {"role": "user", "content": user}},
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(base, "/")+"/chat/completions", bytes.NewReader(corpo))
	if err != nil {
		return nil, modello, fmt.Errorf("base_url non valida")
	}
	req.Header.Set("Content-Type", "application/json")
	if key := chiaveOpenAIPer(p); key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	resp, err := netguard.Client(p.timeout).Do(req)
	if err != nil {
		return nil, modello, fmt.Errorf("chiamata al provider OpenAI-compatibile fallita: %w", netguard.SenzaURL(err))
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxRispostaLLM))
	if resp.StatusCode != http.StatusOK {
		return nil, modello, fmt.Errorf("il provider ha risposto %d", resp.StatusCode)
	}
	var r struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if json.Unmarshal(body, &r) != nil || len(r.Choices) == 0 {
		return nil, modello, fmt.Errorf("risposta del provider non interpretabile")
	}
	return interpretaScelte(r.Choices[0].Message.Content), modello, nil
}
