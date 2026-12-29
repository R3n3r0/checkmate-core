package agent

import (
	"context"
	"errors"

	"github.com/cloudwego/eino/components/model"
	"github.com/cloudwego/eino/schema"
)

// errBudget ferma il grafo quando i passi del modello sono finiti.
var errBudget = errors.New("budget di passi esaurito")

// modelloABudget conta i turni del modello e ferma l'agente oltre max_steps.
type modelloABudget struct {
	inner model.ToolCallingChatModel
	st    *stato
}

func (m *modelloABudget) prendiTurno() error {
	m.st.mu.Lock()
	defer m.st.mu.Unlock()
	if m.st.modello >= m.st.cfg.MaxSteps {
		m.st.fine = FineMaxSteps
		return errBudget
	}
	m.st.modello++
	return nil
}

func (m *modelloABudget) Generate(ctx context.Context, in []*schema.Message, opts ...model.Option) (*schema.Message, error) {
	if err := m.prendiTurno(); err != nil {
		return nil, err
	}
	return m.inner.Generate(ctx, in, opts...)
}

func (m *modelloABudget) Stream(ctx context.Context, in []*schema.Message, opts ...model.Option) (*schema.StreamReader[*schema.Message], error) {
	if err := m.prendiTurno(); err != nil {
		return nil, err
	}
	return m.inner.Stream(ctx, in, opts...)
}

func (m *modelloABudget) WithTools(tools []*schema.ToolInfo) (model.ToolCallingChatModel, error) {
	inner, err := m.inner.WithTools(tools)
	if err != nil {
		return nil, err
	}
	return &modelloABudget{inner: inner, st: m.st}, nil
}
