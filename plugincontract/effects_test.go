package plugincontract

import "testing"

func TestHasEffectDichiarati(t *testing.T) {
	m := Manifest{Effects: []Effect{EffectNetPublic, EffectSecrets}}
	if !m.EffectsDeclared() {
		t.Fatal("EffectsDeclared falso con effetti dichiarati")
	}
	for e, atteso := range map[Effect]bool{
		EffectNetPublic: true, EffectSecrets: true,
		EffectNetPrivate: false, EffectIntrusive: false,
		EffectReadsAllData: false, EffectWritesExternal: false, EffectNone: false,
	} {
		if m.HasEffect(e) != atteso {
			t.Errorf("HasEffect(%s) = %v, atteso %v", e, !atteso, atteso)
		}
	}
}

func TestHasEffectDefaultPrudente(t *testing.T) {
	for _, m := range []Manifest{{}, {Effects: []Effect{}}} {
		if m.EffectsDeclared() {
			t.Fatal("EffectsDeclared vero senza effetti")
		}
		for e, atteso := range map[Effect]bool{
			EffectNetPublic: true, EffectNetPrivate: true, EffectIntrusive: true,
			// Mai per default: non danno permessi in più a chi non dichiara.
			EffectReadsAllData: false, EffectWritesExternal: false, EffectSecrets: false,
			EffectNone: false,
		} {
			if m.HasEffect(e) != atteso {
				t.Errorf("senza effetti, HasEffect(%s) = %v, atteso %v", e, !atteso, atteso)
			}
		}
	}
}

func TestHasEffectNone(t *testing.T) {
	m := Manifest{Effects: []Effect{EffectNone}}
	if !m.EffectsDeclared() || !m.HasEffect(EffectNone) {
		t.Fatal("none dichiarato non riconosciuto")
	}
	for _, e := range []Effect{EffectNetPublic, EffectNetPrivate, EffectIntrusive} {
		if m.HasEffect(e) {
			t.Errorf("none dichiarato: HasEffect(%s) vero", e)
		}
	}
}

func TestEffectKnown(t *testing.T) {
	for _, e := range EffettiNoti {
		if !e.Known() {
			t.Errorf("%s non noto", e)
		}
	}
	for _, e := range []Effect{"", "net", "NET:PUBLIC", "reads:all"} {
		if e.Known() {
			t.Errorf("%q noto", e)
		}
	}
}
