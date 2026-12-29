package main

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// esecuzione e' tutto cio' che serve a lanciare ZAP.
type esecuzione struct {
	lavoro  string
	args    []string
	env     []string
	segreti []string
}

// preparaEsecuzione scrive piano e configurazione nella directory
// dell'esecuzione e costruisce la riga di comando. La credenziale del proxy e
// la chiave API stanno nel file di configurazione (0600), non in argv, che
// chiunque sulla macchina puo' leggere.
func preparaEsecuzione(lavoro string, imp impostazioni, b bersaglio, spec *specRidotta, px proxyZAP, heapMB int) (esecuzione, error) {
	casa := filepath.Join(lavoro, "home")
	tmp := filepath.Join(lavoro, "tmp")
	dirRap := filepath.Join(lavoro, "report")
	for _, d := range []string{casa, tmp, dirRap} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return esecuzione{}, fmt.Errorf("directory temporanea: %w", err)
		}
	}
	y, err := yaml.Marshal(Piano(imp, b, spec, dirRap))
	if err != nil {
		return esecuzione{}, fmt.Errorf("piano di ZAP: %w", err)
	}
	filePiano := filepath.Join(lavoro, "plan.yaml")
	if err := os.WriteFile(filePiano, y, 0o600); err != nil {
		return esecuzione{}, fmt.Errorf("piano di ZAP: %w", err)
	}
	chiave := casuale(24)
	conf := ConfigurazioneZAP(px, chiave)
	fileConf := filepath.Join(lavoro, "zap.properties")
	if err := os.WriteFile(fileConf, []byte(conf), 0o600); err != nil {
		return esecuzione{}, fmt.Errorf("configurazione di ZAP: %w", err)
	}
	porta, err := portaLibera()
	if err != nil {
		return esecuzione{}, err
	}
	args := ArgomentiJava(heapMB, casa, tmp)
	args = append(args,
		"-jar", filepath.Join(dirZAP, "zap.jar"),
		"-cmd",
		// -silent: nessuna richiesta non richiesta (controllo degli
		// aggiornamenti, news); -notel: niente telemetria.
		"-silent", "-notel",
		"-dir", filepath.Join(casa, "zap"),
		"-installdir", dirZAP,
		"-configfile", fileConf,
		"-host", "127.0.0.1", "-port", strconv.Itoa(porta),
		"-autorun", filePiano,
	)
	return esecuzione{lavoro: lavoro, args: args, env: ambiente(casa, tmp), segreti: []string{px.url, px.password, chiave}}, nil
}

// ArgomentiJava sono le opzioni della JVM: heap fissato, un garbage collector
// seriale e pochi thread (il cgroup dei plugin limita i processi), niente
// file hsperfdata, headless, HOME e /tmp nella directory dell'esecuzione.
// Le due opzioni jdk.http.auth riabilitano Basic verso il proxy, che Java
// disattiva per default nei tunnel HTTPS.
func ArgomentiJava(heapMB int, casa, tmp string) []string {
	return []string{
		"-Xmx" + strconv.Itoa(heapMB) + "m",
		"-Xss512k",
		"-XX:+UseSerialGC",
		"-XX:ActiveProcessorCount=2",
		"-XX:MaxMetaspaceSize=256m",
		"-XX:ReservedCodeCacheSize=96m",
		"-XX:CompressedClassSpaceSize=128m",
		"-XX:-UsePerfData",
		"-Djava.awt.headless=true",
		"-Duser.home=" + casa,
		"-Djava.io.tmpdir=" + tmp,
		"-Djdk.http.auth.tunneling.disabledSchemes=",
		"-Djdk.http.auth.proxying.disabledSchemes=",
	}
}

// ConfigurazioneZAP e' il file -configfile: proxy a monte (il proxy netguard,
// con la sua credenziale), chiave API casuale, nessun controllo degli
// aggiornamenti e nessuna installazione di add-on. Le chiavi sono quelle
// dell'add-on network di ZAP 2.17 (network.connection.httpProxy.*).
func ConfigurazioneZAP(px proxyZAP, chiaveAPI string) string {
	righe := []string{
		"network.connection.httpProxy.enabled=true",
		"network.connection.httpProxy.host=" + px.host,
		"network.connection.httpProxy.port=" + strconv.Itoa(px.porta),
		"network.connection.httpProxy.authEnabled=true",
		"network.connection.httpProxy.realm=netguard",
		"network.connection.httpProxy.username=" + px.utente,
		"network.connection.httpProxy.password=" + px.password,
		"network.connection.httpProxy.storePass=false",
		"network.connection.socksProxy.enabled=false",
		"network.connection.timeoutInSecs=20",
		// ZAP tiene solo 5 istanze di un avviso sistemico (lo stesso
		// header mancante su ogni pagina): il rapporto direbbe 5 pagine
		// anche quando lo spider ne ha visitate centinaia.
		"alert.systemicLimit=" + strconv.Itoa(limiteSistemico),
		"api.key=" + chiaveAPI,
		"api.disablekey=false",
		"start.checkForUpdates=false",
		"start.checkAddonUpdates=false",
		"start.installAddonUpdates=false",
		"start.installScannerRules=false",
		"start.reportReleaseAddons=false",
		"start.reportBetaAddons=false",
		"start.reportAlphaAddons=false",
	}
	return strings.Join(righe, "\n") + "\n"
}

// ambiente e' l'ambiente di Java: PATH e locale, HOME e TMPDIR nella
// directory dell'esecuzione, e MALLOC_ARENA_MAX basso perche' le arene di
// glibc per thread contano nel limite di memoria. Nessuna variabile di proxy:
// ZAP non le legge, e il proxy e' nel file di configurazione.
func ambiente(casa, tmp string) []string {
	env := []string{"HOME=" + casa, "TMPDIR=" + tmp, "MALLOC_ARENA_MAX=2"}
	for _, k := range []string{"PATH", "LANG", "LC_ALL", "TZ"} {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	return env
}

// portaLibera trova una porta libera di loopback per il proxy interno di ZAP,
// che in modalita' -cmd non serve ma ZAP apre comunque.
func portaLibera() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, fmt.Errorf("porta locale per ZAP: %w", err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port, nil
}

func casuale(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
