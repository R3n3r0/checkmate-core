package main

import "time"

const (
	kindNetblock = "netblock-asset"
	userAgent    = "checkmate-netblock-recon/0.1"

	maxSemi             = 50
	maxTestoOrg         = 100
	minBitsIPv4         = 8
	minBitsIPv6         = 16
	ptrMaxDefault       = 22
	ptrMaxMinimo        = 16
	bitsIPv6Enumerabili = 120
	maxPrefissiDefault  = 200
	maxPrefissiMassimo  = 2000
	maxIPDefault        = 4096
	maxIPMassimo        = 16384
	maxTLSDefault       = 256
	maxTLSMassimo       = 2048
	maxRDAPDefault      = 50
	maxRDAPMassimo      = 200
	concorrenzaDefault  = 20
	concorrenzaMassima  = 100
	queryTimeoutDefault = 3 * time.Second
	queryTimeoutMassimo = 10 * time.Second
	timeoutDefault      = 5 * time.Minute
	timeoutMassimo      = 10 * time.Minute
	maxNomi             = 5000
	maxSuggerimenti     = 10
	maxErrori           = 50
	maxRigheRender      = 1000
)

// Tipi di seme.
const (
	semeASN  = "asn"
	semeCIDR = "cidr"
	semeIP   = "ip"
	semeOrg  = "org"
)
