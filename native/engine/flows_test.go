package engine

import (
	"encoding/binary"
	"io"
	"net/netip"
	"os"
	"testing"
	"time"
)

func tcpPkt(src, dst netip.AddrPort, flags byte, payload []byte) []byte {
	l4 := make([]byte, 20+len(payload))
	binary.BigEndian.PutUint16(l4[0:2], src.Port())
	binary.BigEndian.PutUint16(l4[2:4], dst.Port())
	binary.BigEndian.PutUint32(l4[4:8], 1000)
	l4[12] = 5 << 4
	l4[13] = flags
	binary.BigEndian.PutUint16(l4[14:16], 65535)
	copy(l4[20:], payload)
	return buildIP(src.Addr(), dst.Addr(), protoTCP, l4)
}

// Connections Aspida stops (ad servers, blocked apps) leave the table soon, not after 30 minutes.
func TestStoppedFlowsLeave(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	go io.Copy(io.Discard, r)
	defer w.Close()
	e := &Engine{tun: w, flows: map[flowKey]*flow{}}
	app := netip.MustParseAddr("10.0.0.2")
	ad := netip.MustParseAddrPort("203.0.113.7:443")
	// 200 connections to an ad server that was stopped (SNI) and one normal connection.
	for i := 0; i < 200; i++ {
		src := netip.AddrPortFrom(app, uint16(20000+i))
		k := flowKey{protoTCP, src, ad}
		f := &flow{blocked: ActSNI, sniDone: true}
		f.last.Store(time.Now().Unix())
		e.flows[k] = f
		// The app sends one more packet (a retransmission): Aspida answers with a reset.
		e.outbound(tcpPkt(src, ad, tcpACK, []byte("x")))
	}
	normal := flowKey{protoTCP, netip.AddrPortFrom(app, 40000), netip.MustParseAddrPort("198.51.100.1:443")}
	nf := &flow{sniDone: true}
	nf.last.Store(time.Now().Unix())
	e.flows[normal] = nf

	e.sweepFlows(time.Now().Unix() + 61)
	if n := len(e.flows); n != 1 {
		t.Fatalf("%d connections left one minute later, want only the normal one", n)
	}
	if e.flows[normal] == nil {
		t.Fatal("the normal connection was removed")
	}
}
