package main

import (
	"bufio"
	"bytes"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// primaRiga ritorna la prima riga non vuota di stderr, senza la URL del
// bersaglio (la query puo' contenere un token) e senza colori.
func primaRiga(b []byte, t bersaglio) string {
	sc := bufio.NewScanner(bytes.NewReader(b))
	s := ""
	for sc.Scan() {
		if l := strings.TrimSpace(sc.Text()); l != "" {
			s = l
			break
		}
	}
	s = ansi.ReplaceAllString(s, "")
	if t.perNuclei != "" {
		s = strings.ReplaceAll(s, t.perNuclei, t.asset)
	}
	return troncaTesto(s, 200)
}

var ansi = regexp.MustCompile(`\x1b\[[0-9;]*[A-Za-z]`)

func unisci(porte []int) string {
	s := make([]string, len(porte))
	for i, p := range porte {
		s[i] = strconv.Itoa(p)
	}
	return strings.Join(s, ",")
}

func contiene(l []string, s string) bool {
	for _, v := range l {
		if v == s {
			return true
		}
	}
	return false
}

func troncaTesto(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}

// ordinate ritorna le chiavi di un insieme, in ordine.
func ordinate(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
