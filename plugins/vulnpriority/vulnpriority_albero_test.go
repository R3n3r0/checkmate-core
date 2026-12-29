package main

import "testing"

func TestAlberoCompleto(t *testing.T) {
	n := 0
	for _, e := range []string{"none", "poc", "active"} {
		for _, a := range []string{"no", "yes"} {
			for _, i := range []string{"partial", "total"} {
				for _, m := range []string{"low", "medium", "high"} {
					if _, ok := alberoCISA[e+"/"+a+"/"+i+"/"+m]; !ok {
						t.Errorf("manca %s/%s/%s/%s", e, a, i, m)
					}
					n++
				}
			}
		}
	}
	if n != len(alberoCISA) {
		t.Errorf("tabella con %d voci, attese %d", len(alberoCISA), n)
	}
	// Alcune righe note del CISA SSVC Guide.
	for k, atteso := range map[string]string{
		"active/yes/total/high": decAct, "active/no/total/medium": decAttend,
		"none/no/partial/low": decTrack, "poc/no/total/medium": decTrackStar, "none/yes/partial/high": decAttend,
	} {
		if alberoCISA[k] != atteso {
			t.Errorf("%s = %s, atteso %s", k, alberoCISA[k], atteso)
		}
	}
}

func TestPercorsoVulnrichment(t *testing.T) {
	for cve, atteso := range map[string]string{
		"CVE-2024-21412": "/2024/21xxx/CVE-2024-21412.json",
		"CVE-2024-0001":  "/2024/0xxx/CVE-2024-0001.json",
		"CVE-2021-1234":  "/2021/1xxx/CVE-2021-1234.json",
	} {
		if p, err := percorsoVulnrichment(cve); err != nil || p != atteso {
			t.Errorf("%s: %q %v", cve, p, err)
		}
	}
	if _, err := percorsoVulnrichment("CVE-24-1/../x"); err == nil {
		t.Error("percorso non canonico accettato")
	}
}
