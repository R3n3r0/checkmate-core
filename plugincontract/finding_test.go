package plugincontract

import "testing"

func TestFindingFingerprintENormalize(t *testing.T) {
	a := Finding{Asset: "10.0.0.1", Kind: "open-port", Key: "tcp/22", Title: "22 aperta"}
	b := a
	b.Asset = "10.0.0.1 "
	b.Title = "titolo diverso"
	b.Normalize()
	if a.Fingerprint() != b.Fingerprint() {
		t.Error("l'identità deve dipendere solo da asset, kind e key")
	}
	if b.Severity != SeverityInfo {
		t.Errorf("gravità di default %q, attesa info", b.Severity)
	}
	if c := (Finding{Asset: "x", Kind: "k", Key: "1"}); c.Normalize() {
		t.Error("un finding senza titolo non è valido")
	}
	if d := (Finding{Asset: "x", Kind: "k", Key: "1", Title: "t", Severity: "grave"}); d.Normalize() {
		t.Error("una gravità sconosciuta non è valida")
	}
	if SeverityCritical.Rank() <= SeverityHigh.Rank() {
		t.Error("ordine delle gravità errato")
	}
}
