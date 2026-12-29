package netguard

import (
	"context"
	"net/netip"
	"syscall"
)

// controlla e' il ControlContext del net.Dialer: le regole di sempre
// sull'indirizzo risolto e, con un ambito, il confronto dell'IP. Un IP
// nelle voci IP o rete e un resolver di sistema sulla 53 passano; un IP per
// un nome ammesso (da DialContext, o con PerNome) passa se e' pubblico; ogni
// altro IP e' fuori.
func (d *DialerControllato) controlla(ctx context.Context, network, address string, c syscall.RawConn) error {
	if err := Controlla(network, address, c); err != nil {
		return err
	}
	if d.Extra != nil {
		if err := d.Extra(network, address, c); err != nil {
			return err
		}
	}
	a := d.ambito()
	if a == nil {
		return nil
	}
	v, _ := ctx.Value(ambitoVerificato{}).(verificato)
	if v.a != a {
		v = verificato{}
	}
	if v.segnalata {
		return nil
	}
	host := hostDellIndirizzo(address)
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return erroreFuori(host)
	}
	if a.Ammette(host) || resolverDiSistema(address, ip) {
		return nil
	}
	nome := v.nome
	if nome == "" {
		nome = nomeDiPerNome(ctx, a, ip)
	}
	if nome == "" {
		d.fuori(a, host, a.registra)
		if a.registra {
			return nil
		}
		return erroreFuori(host)
	}
	if !nonPubblico(ip) {
		return nil
	}
	d.fuori(a, nome+" -> "+host+" (indirizzo privato)", a.registra)
	if a.registra {
		return nil
	}
	return erroreNonPubblico(nome, ip)
}
