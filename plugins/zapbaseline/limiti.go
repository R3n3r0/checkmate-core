package main

import (
	"fmt"
)

// limitiProcesso ritorna i limiti di memoria (RLIMIT_DATA, byte) e di CPU
// (RLIMIT_CPU, secondi) del processo; 0 = nessun limite. E' una variabile per
// i test.
var limitiProcesso = leggiLimiti

// verificaLimiti controlla che il plugin giri con il profilo Docker di ZAP
// (PLUGIN_MEMORY_MB 2048, PLUGIN_CPU_SECONDS 600): con i default dell'host
// (512 MiB, 60 s) Java muore all'avvio o a meta' spider, e l'errore che
// arriva e' un "processo terminato" senza spiegazioni. Ritorna lo heap da
// dare a Java, mai oltre meta' del limite di memoria: il resto serve a
// metaspace, thread e buffer.
func verificaLimiti(heapMB int) (int, error) {
	mem, cpu := limitiProcesso()
	if mem > 0 && mem < memoriaMinimaMiB<<20 {
		return 0, fmt.Errorf("limite di memoria dei plugin di %d MiB: ZAP ne chiede almeno %d (PLUGIN_MEMORY_MB=2048, come nell'immagine Docker)", mem>>20, memoriaMinimaMiB)
	}
	if cpu > 0 && cpu < cpuMinimaSecondi {
		return 0, fmt.Errorf("limite di CPU dei plugin di %d s: ZAP ne chiede almeno %d (PLUGIN_CPU_SECONDS=600, come nell'immagine Docker)", cpu, cpuMinimaSecondi)
	}
	if mem > 0 {
		if m := int(mem >> 20 / 2); heapMB > m {
			heapMB = m
		}
	}
	return heapMB, nil
}
