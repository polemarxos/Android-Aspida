package engine

import (
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"testing"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

// Filtering over IPv6 through WireGuard with the phone's small MTU (1280: big ClientHellos
// come in two pieces).
func TestHTTPSFilterIPv6Tunnel(t *testing.T) {
	resetState(10302)
	sPriv, sPub := genKey()
	cPriv, cPub := genKey()
	sdev, snet, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.67.0.1"), netip.MustParseAddr("fd00:67::1")}, nil, 1280)
	if err != nil {
		t.Fatal(err)
	}
	server := device.NewDevice(sdev, conn.NewDefaultBind(), device.NewLogger(device.LogLevelError, "srv "))
	defer server.Close()
	if err := server.IpcSet(fmt.Sprintf("private_key=%s\nlisten_port=51998\npublic_key=%s\nallowed_ip=10.67.0.2/32\nallowed_ip=fd00:67::2/128\n",
		hex.EncodeToString(sPriv[:]), hex.EncodeToString(cPub[:]))); err != nil {
		t.Fatal(err)
	}
	server.Up()
	site := newTestSite(t, "site.test")
	hl, err := snet.ListenTCP(&net.TCPAddr{IP: net.ParseIP("fd00:67::1"), Port: 443})
	if err != nil {
		t.Fatal(err)
	}
	site.serve(t, hl)

	ph := newPhoneMTU(t, 1280, "10.67.0.2", "fd00:67::2")
	uapiC := fmt.Sprintf("private_key=%s\nreplace_peers=true\npublic_key=%s\nendpoint=127.0.0.1:51998\nallowed_ip=0.0.0.0/0\nallowed_ip=::/0\n",
		hex.EncodeToString(cPriv[:]), hex.EncodeToString(sPub[:]))
	if err := Start(ph.fd, 1280, uapiC, true); err != nil {
		t.Fatal(err)
	}
	aspidaCA := setupHTTPSFilter(t, site, 10302, `,"tunAddrs":["10.67.0.2/32","fd00:67::2/128"]`)
	checkFiltering(t, browser(ph, netip.MustParseAddrPort("[fd00:67::1]:443"), "site.test", aspidaCA), "https://site.test")
	t.Log(diag.stepReport())
}
