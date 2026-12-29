package main

import (
	"encoding/xml"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// --- interpretazione dell'XML di nmap ---

// nmapHost e' un <host> dell'XML di nmap.
type nmapHost struct {
	Status struct {
		State  string `xml:"state,attr"`
		Reason string `xml:"reason,attr"`
	} `xml:"status"`
	Addresses []struct {
		Addr string `xml:"addr,attr"`
		Type string `xml:"addrtype,attr"`
	} `xml:"address"`
	Hostnames struct {
		Names []struct {
			Name string `xml:"name,attr"`
		} `xml:"hostname"`
	} `xml:"hostnames"`
	Ports struct {
		Ports []struct {
			Protocol string `xml:"protocol,attr"`
			PortID   int    `xml:"portid,attr"`
			State    struct {
				State  string `xml:"state,attr"`
				Reason string `xml:"reason,attr"`
			} `xml:"state"`
			Service struct {
				Name      string   `xml:"name,attr"`
				Product   string   `xml:"product,attr"`
				Version   string   `xml:"version,attr"`
				ExtraInfo string   `xml:"extrainfo,attr"`
				Tunnel    string   `xml:"tunnel,attr"`
				CPEs      []string `xml:"cpe"`
			} `xml:"service"`
		} `xml:"port"`
	} `xml:"ports"`
	OS struct {
		Matches []struct {
			Name     string `xml:"name,attr"`
			Accuracy int    `xml:"accuracy,attr"`
		} `xml:"osmatch"`
	} `xml:"os"`
}

type nmaprun struct {
	Hosts    []nmapHost `xml:"host"`
	RunStats struct {
		Finished struct {
			Elapsed float64 `xml:"elapsed,attr"`
			Summary string  `xml:"summary,attr"`
		} `xml:"finished"`
	} `xml:"runstats"`
}

// Interpreta traduce l'XML di nmap nel risultato che viaggia nel flow. Le
// chiavi coincidono con quelle di port-scan (host, open, open_csv, closed) cosi'
// i due scanner sono intercambiabili a valle: si puo' sostituire l'uno con
// l'altro senza rifare il confronto con gli attesi.
//
// Con un bersaglio a piu' host (CIDR, intervallo) il risultato principale e'
// quello del primo host, come prima; "hosts" li contiene tutti, nell'ordine di
// nmap, e "services" raccoglie le porte aperte di tutti, ognuna col suo host.
func Interpreta(out []byte) (map[string]any, error) {
	var run nmaprun
	if err := xml.Unmarshal(out, &run); err != nil {
		return nil, err
	}

	durata := int64(run.RunStats.Finished.Elapsed * 1000)
	if len(run.Hosts) == 0 {
		return map[string]any{
			"host": "", "state": "down", "open": []int{}, "open_csv": "",
			"closed": []int{}, "services": []map[string]any{}, "os": "",
			"duration_ms": durata, "hosts": []map[string]any{},
			"detail": strings.TrimSpace(run.RunStats.Finished.Summary),
		}, nil
	}

	tutti := make([]map[string]any, 0, len(run.Hosts))
	servizi := []map[string]any{}
	for _, h := range run.Hosts {
		r := interpretaHost(h)
		r["duration_ms"] = durata
		tutti = append(tutti, r)
		servizi = append(servizi, r["services"].([]map[string]any)...)
	}
	res := map[string]any{}
	for k, v := range tutti[0] {
		res[k] = v
	}
	res["hosts"] = tutti
	if len(tutti) > 1 {
		res["services"] = servizi
		res["services_csv"] = riassuntoServizi(servizi)
	}
	return res, nil
}

// interpretaHost traduce un singolo <host> dell'XML.
func interpretaHost(h nmapHost) map[string]any {
	res := map[string]any{
		"host": "", "state": h.Status.State, "open": []int{}, "open_csv": "",
		"closed": []int{}, "services": []map[string]any{}, "os": "",
	}
	for _, a := range h.Addresses {
		if a.Type == "ipv4" || a.Type == "ipv6" {
			res["host"] = a.Addr
			break
		}
	}
	if len(h.Hostnames.Names) > 0 && h.Hostnames.Names[0].Name != "" {
		res["hostname"] = h.Hostnames.Names[0].Name
	}

	aperte, chiuse := []int{}, []int{}
	servizi := make([]map[string]any, 0, len(h.Ports.Ports))
	for _, p := range h.Ports.Ports {
		if p.State.State == "open" {
			aperte = append(aperte, p.PortID)
		} else {
			chiuse = append(chiuse, p.PortID)
			continue
		}
		versione := strings.TrimSpace(strings.Join([]string{p.Service.Product, p.Service.Version}, " "))
		servizi = append(servizi, map[string]any{
			// host in ogni riga: con piu' host e' l'unico modo di sapere a
			// chi appartiene la porta, ed e' il campo che legge cve-lookup.
			"host":     res["host"],
			"port":     p.PortID,
			"protocol": p.Protocol,
			"state":    p.State.State,
			"service":  p.Service.Name,
			"product":  p.Service.Product,
			"version":  p.Service.Version,
			// banner e' prodotto e versione insieme: e' la forma che si
			// confronta con una cella di CSV di attesi.
			"banner":     versione,
			"extra_info": p.Service.ExtraInfo,
			"tunnel":     p.Service.Tunnel,
			"cpe":        p.Service.CPEs,
		})
	}
	sort.Ints(aperte)
	sort.Ints(chiuse)
	sort.Slice(servizi, func(i, j int) bool { return servizi[i]["port"].(int) < servizi[j]["port"].(int) })

	if len(h.OS.Matches) > 0 {
		res["os"] = h.OS.Matches[0].Name
		res["os_accuracy"] = h.OS.Matches[0].Accuracy
	}
	res["open"] = aperte
	res["closed"] = chiuse
	res["open_csv"] = unisci(aperte)
	res["services"] = servizi
	res["services_csv"] = riassuntoServizi(servizi)
	return res
}

// riassuntoServizi mette in una cella sola cio' che nmap ha riconosciuto:
// "22:OpenSSH 9.2p1,443:nginx 1.24.0". E' la forma confrontabile con una colonna
// di un CSV di attesi, che e' il motivo per cui si vogliono le versioni.
func riassuntoServizi(servizi []map[string]any) string {
	parti := make([]string, 0, len(servizi))
	for _, s := range servizi {
		etichetta, _ := s["banner"].(string)
		if etichetta == "" {
			etichetta, _ = s["service"].(string)
		}
		if etichetta == "" {
			continue
		}
		parti = append(parti, fmt.Sprintf("%v:%s", s["port"], etichetta))
	}
	return strings.Join(parti, ",")
}

func unisci(porte []int) string {
	s := make([]string, len(porte))
	for i, p := range porte {
		s[i] = strconv.Itoa(p)
	}
	return strings.Join(s, ",")
}
