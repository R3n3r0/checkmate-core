package agent

import (
	"context"
	"fmt"
	"sync"

	"github.com/cloudwego/eino/components/model"
	"github.com/cloudwego/eino/schema"
)

// passoCopione decide la risposta del modello a un turno, vedendo i messaggi.
type passoCopione func(in []*schema.Message) *schema.Message

// copione è lo stato condiviso dal modello finto e dalle sue copie con tool.
type copione struct {
	mu       sync.Mutex
	passi    []passoCopione
	turni    int // chiamate con gli strumenti
	sintesi  int // chiamate senza strumenti
	strument []*schema.ToolInfo
	visti    [][]*schema.Message
	// blocca, se vero, fa attendere ogni Generate fino alla scadenza del ctx.
	blocca bool
	// bloccaDal, se > 0, fa lo stesso dal turno con strumenti di quell'indice.
	bloccaDal int
	// stream conta le chiamate a Stream: l'agente usa solo Generate.
	stream int
}

// modelloFinto implementa model.ToolCallingChatModel.
type modelloFinto struct {
	c        *copione
	conTools bool
}

func (m *modelloFinto) Generate(ctx context.Context, in []*schema.Message, _ ...model.Option) (*schema.Message, error) {
	m.c.mu.Lock()
	blocca := m.c.blocca || m.c.bloccaDal > 0 && m.conTools && m.c.turni >= m.c.bloccaDal
	m.c.mu.Unlock()
	if blocca {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	m.c.mu.Lock()
	defer m.c.mu.Unlock()
	m.c.visti = append(m.c.visti, in)
	if !m.conTools {
		m.c.sintesi++
		return schema.AssistantMessage("Sintesi finale dopo il budget.", nil), nil
	}
	i := m.c.turni
	m.c.turni++
	if i < len(m.c.passi) {
		return m.c.passi[i](in), nil
	}
	return schema.AssistantMessage("Valutazione conclusa.", nil), nil
}

func (m *modelloFinto) Stream(ctx context.Context, in []*schema.Message, opts ...model.Option) (*schema.StreamReader[*schema.Message], error) {
	m.c.mu.Lock()
	m.c.stream++
	m.c.mu.Unlock()
	msg, err := m.Generate(ctx, in, opts...)
	if err != nil {
		return nil, err
	}
	return schema.StreamReaderFromArray([]*schema.Message{msg}), nil
}

func (m *modelloFinto) WithTools(tools []*schema.ToolInfo) (model.ToolCallingChatModel, error) {
	m.c.mu.Lock()
	m.c.strument = tools
	m.c.mu.Unlock()
	return &modelloFinto{c: m.c, conTools: true}, nil
}

// fabbrica ritorna una FabbricaModello che usa il copione.
func fabbrica(c *copione) FabbricaModello {
	return func(context.Context, string) (model.ToolCallingChatModel, string, string, error) {
		return &modelloFinto{c: c}, "finto", "copione", nil
	}
}

var idChiamata int

// chiamaTool è un turno del modello con una o più tool call.
func chiamaTool(calls ...[2]string) passoCopione {
	return func([]*schema.Message) *schema.Message {
		var tc []schema.ToolCall
		for _, c := range calls {
			idChiamata++
			tc = append(tc, schema.ToolCall{ID: fmt.Sprintf("call_%d", idChiamata), Type: "function",
				Function: schema.FunctionCall{Name: c[0], Arguments: c[1]}})
		}
		return schema.AssistantMessage("", tc)
	}
}

// risposta è un turno finale del modello.
func risposta(testo string) passoCopione {
	return func([]*schema.Message) *schema.Message { return schema.AssistantMessage(testo, nil) }
}
