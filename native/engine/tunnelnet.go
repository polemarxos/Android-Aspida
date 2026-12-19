package engine

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
)

// tunnelNet lets Aspida itself open connections through the WireGuard tunnel (for HTTPS
// filtering of apps that use the tunnel): a small network stack with the phone's tunnel
// address, whose packets go into WireGuard. Its connections use local ports from 61000 up, which
// Android never gives to apps, so the answers are told apart from the apps' ones.
type tunnelNet struct {
	s      *stack.Stack
	ep     *channel.Endpoint
	addrs  map[netip.Addr]bool
	ctx    context.Context
	cancel context.CancelFunc
}

const tunnelPortStart = 61000

func newTunnelNet(e *Engine, mtu int, addrs []netip.Addr) (*tunnelNet, error) {
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
	})
	sack := tcpip.TCPSACKEnabled(true)
	s.SetTransportProtocolOption(tcp.ProtocolNumber, &sack)
	ep := channel.New(512, uint32(mtu), "")
	if err := s.CreateNIC(nicID, ep); err != nil {
		return nil, errString(err.String())
	}
	t := &tunnelNet{s: s, ep: ep, addrs: map[netip.Addr]bool{}}
	for _, a := range addrs {
		proto := ipv4.ProtocolNumber
		if a.Is6() {
			proto = ipv6.ProtocolNumber
		}
		pa := tcpip.ProtocolAddress{Protocol: proto, AddressWithPrefix: tcpip.AddrFromSlice(a.AsSlice()).WithPrefix()}
		if err := s.AddProtocolAddress(nicID, pa, stack.AddressProperties{}); err != nil {
			return nil, errString(err.String())
		}
		t.addrs[a] = true
	}
	s.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: nicID},
		{Destination: header.IPv6EmptySubnet, NIC: nicID},
	})
	if err := s.SetPortRange(tunnelPortStart, 65535); err != nil {
		return nil, errString(err.String())
	}
	t.ctx, t.cancel = context.WithCancel(context.Background())
	go func() {
		for {
			pkt := ep.ReadContext(t.ctx)
			if pkt == nil {
				return
			}
			v := pkt.ToView()
			b := append([]byte(nil), v.AsSlice()...)
			v.Release()
			pkt.DecRef()
			if wg := e.wg; wg != nil {
				wg.Send(b)
			}
		}
	}()
	return t, nil
}

// deliver takes an answer from the tunnel if it belongs to one of Aspida's own connections.
func (t *tunnelNet) deliver(pkt []byte) bool {
	p, ok := parsePacket(pkt)
	if !ok || p.proto != protoTCP || p.l4Len == 0 || p.dport < tunnelPortStart || !t.addrs[p.dst] {
		return false
	}
	proto := ipv4.ProtocolNumber
	if p.ver == 6 {
		proto = ipv6.ProtocolNumber
	}
	pkb := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(append([]byte(nil), pkt...))})
	t.ep.InjectInbound(proto, pkb)
	pkb.DecRef()
	return true
}

func (t *tunnelNet) dial(ctx context.Context, dst netip.AddrPort) (net.Conn, error) {
	proto := ipv4.ProtocolNumber
	if dst.Addr().Is6() {
		proto = ipv6.ProtocolNumber
	}
	return gonet.DialContextTCP(ctx, t.s, tcpip.FullAddress{NIC: nicID, Addr: tcpip.AddrFromSlice(dst.Addr().AsSlice()), Port: dst.Port()}, proto)
}

func (t *tunnelNet) close() {
	t.cancel()
	t.s.Close()
	t.ep.Close()
}

var tunnelNetMu sync.Mutex

// dialTunnel opens a TCP connection through the WireGuard tunnel.
func (e *Engine) dialTunnel(ctx context.Context, dst netip.AddrPort) (net.Conn, error) {
	tunnelNetMu.Lock()
	tn := e.tnet.Load()
	if tn == nil {
		var addrs []netip.Addr
		for _, s := range opts.Load().TunAddrs {
			if p, err := netip.ParsePrefix(s); err == nil {
				addrs = append(addrs, p.Addr())
			} else if a, err := netip.ParseAddr(s); err == nil {
				addrs = append(addrs, a)
			}
		}
		if len(addrs) == 0 {
			tunnelNetMu.Unlock()
			return nil, errors.New("tunnel address unknown")
		}
		var err error
		tn, err = newTunnelNet(e, e.mtu, addrs)
		if err != nil {
			tunnelNetMu.Unlock()
			return nil, err
		}
		e.tnet.Store(tn)
	}
	tunnelNetMu.Unlock()
	return tn.dial(ctx, dst)
}
