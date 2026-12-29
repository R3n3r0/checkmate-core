package test

import (
	"testing"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/services/accesso"
	"go-va-continous-scanner/services/findingsreport"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestNodiDiTuttiSegueIlRegistry: un plugin installato che dichiara
// reads:all-data entra in accesso.NodiDiTutti, e ne esce quando lo si
// toglie; uno senza effetti dichiarati non ci entra.
func TestNodiDiTuttiSegueIlRegistry(t *testing.T) {
	_, _, registry := setupFindingsRouter(t, &scanFinti{})
	require.NotContains(t, accesso.NodiDiTutti(), "fd-scan@so")

	e, err := registry.Register(&fakeRunner{manifest: plugincontract.Manifest{
		Name: "fd-tutti", APIVersion: plugincontract.APIVersion,
		Effects: []plugincontract.Effect{plugincontract.EffectReadsAllData},
	}})
	require.NoError(t, err)
	assert.Contains(t, accesso.NodiDiTutti(), e.ID)
	assert.Contains(t, accesso.NodiDiTutti(), findingsreport.ID)

	registry.Unregister(e.ID)
	assert.NotContains(t, accesso.NodiDiTutti(), e.ID)
	assert.Contains(t, accesso.NodiDiTutti(), findingsreport.ID)
}
