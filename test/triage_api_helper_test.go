package test

import (
	"encoding/json"
	"testing"

	"go-va-continous-scanner/dto"

	"github.com/stretchr/testify/require"
)

func decodeDetail(t *testing.T, body []byte) dto.FindingDetailDTO {
	t.Helper()
	var d dto.FindingDetailDTO
	require.NoError(t, json.Unmarshal(body, &d), string(body))
	return d
}

func ptrS(s string) *string { return &s }
