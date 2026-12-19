package engine

import (
	"context"
	"io"
	"net"
	"net/netip"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

// directSink terminates the apps' TCP and UDP connections in a user-space network stack and
// opens real sockets for them. Aspida's own sockets are outside the VPN, so they reach the
// network directly.
type directSink struct {
	e      *Engine
	s      *stack.Stack
	ep     *channel.Endpoint
	ctx    context.Context
	cancel context.CancelFunc
}

const nicID = 1

func newDirectSink(e *Engine, mtu int) (*directSink, error) {
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	sack := tcpip.TCPSACKEnabled(true)
	s.SetTransportProtocolOption(tcp.ProtocolNumber, &sack)
	rcv := tcpip.TCPReceiveBufferSizeRangeOption{Min: 4096, Default: 256 * 1024, Max: 4 * 1024 * 1024}
	s.SetTransportProtocolOption(tcp.ProtocolNumber, &rcv)
	snd := tcpip.TCPSendBufferSizeRangeOption{Min: 4096, Default: 256 * 1024, Max: 4 * 1024 * 1024}
	s.SetTransportProtocolOption(tcp.ProtocolNumber, &snd)

	ep := channel.New(1024, uint32(mtu), "")
	if err := s.CreateNIC(nicID, ep); err != nil {
		return nil, errString(err.String())
	}
	s.SetPromiscuousMode(nicID, true)
	s.SetSpoofing(nicID, true)
	s.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: nicID},
		{Destination: header.IPv6EmptySubnet, NIC: nicID},
	})
	ctx, cancel := context.WithCancel(context.Background())
	d := &directSink{e: e, s: s, ep: ep, ctx: ctx, cancel: cancel}

	tf := tcp.NewForwarder(s, 0, 4096, d.handleTCP)
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tf.HandlePacket)
	uf := udp.NewForwarder(s, d.handleUDP)
	s.SetTransportProtocolHandler(udp.ProtocolNumber, uf.HandlePacket)

	go d.outLoop()
	return d, nil
}

type errString string

func (e errString) Error() string { return string(e) }

func (d *directSink) Send(pkt []byte) {
	var proto tcpip.NetworkProtocolNumber
	switch pkt[0] >> 4 {
	case 4:
		proto = ipv4.ProtocolNumber
	case 6:
		proto = ipv6.ProtocolNumber
	default:
		return
	}
	pkb := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(pkt)})
	d.ep.InjectInbound(proto, pkb)
	pkb.DecRef()
}

func (d *directSink) Close() {
	d.cancel()
	d.s.Close()
	d.ep.Close()
}

func (d *directSink) outLoop() {
	for {
		pkt := d.ep.ReadContext(d.ctx)
		if pkt == nil {
			return
		}
		v := pkt.ToView()
		b := append([]byte(nil), v.AsSlice()...)
		v.Release()
		pkt.DecRef()
		d.e.toTun(b) // recovers from panics itself
	}
}

func addrPort(a tcpip.Address, port uint16) netip.AddrPort {
	ip, _ := netip.AddrFromSlice(a.AsSlice())
	return netip.AddrPortFrom(ip, port)
}

func (d *directSink) handleTCP(r *tcp.ForwarderRequest) {
	id := r.ID()
	dst := addrPort(id.LocalAddress, id.LocalPort)
	src := addrPort(id.RemoteAddress, id.RemotePort)
	d.e.flowsMu.Lock()
	f := d.e.flows[flowKey{protoTCP, src, dst}]
	d.e.flowsMu.Unlock()
	if f == nil && (dst.Port() == filterPort || dst.Port() == httpPort) {
		diag.step("no_flow_found")
	}
	if f != nil && f.filter {
		diag.step("reached_aspida")
		// HTTPS filtering: the connection ends here; Aspida opens its own.
		var wq waiter.Queue
		ep, terr := r.CreateEndpoint(&wq)
		if terr != nil {
			r.Complete(true)
			return
		}
		r.Complete(false)
		ep.SocketOptions().SetKeepAlive(true)
		conn := gonet.NewTCPConn(&wq, ep)
		if dst.Port() == httpPort {
			go d.e.safely(func() { d.e.handleHTTP(conn, dst, f.uid, f.tunnel) })
		} else {
			go d.e.safely(func() { d.e.handleHTTPS(conn, dst, f.uid, f.tunnel, f) })
		}
		return
	}
	start := time.Now()
	out, err := net.DialTimeout("tcp", dst.String(), 15*time.Second)
	ms := time.Since(start).Milliseconds()
	diag.tcpDials.Add(1)
	if err != nil {
		diag.tcpDialFailed.Add(1)
		diag.problem("TCP to %s failed after %d ms: %v", d.e.nameOrAddr(dst), ms, err)
		r.Complete(true)
		return
	}
	diag.tcpDialTime.add(ms)
	if ms > 3000 {
		diag.problem("TCP to %s took %d ms", d.e.nameOrAddr(dst), ms)
	}
	var wq waiter.Queue
	ep, terr := r.CreateEndpoint(&wq)
	if terr != nil {
		out.Close()
		r.Complete(true)
		return
	}
	r.Complete(false)
	ep.SocketOptions().SetKeepAlive(true)
	in := gonet.NewTCPConn(&wq, ep)
	relayTCP(in, out)
}

type halfCloser interface {
	CloseWrite() error
}

func relayTCP(a, b net.Conn) {
	done := make(chan struct{}, 2)
	pipe := func(dst, src net.Conn) {
		_, _ = io.Copy(dst, src)
		if hc, ok := dst.(halfCloser); ok {
			_ = hc.CloseWrite()
		} else {
			_ = dst.Close()
		}
		done <- struct{}{}
	}
	go pipe(a, b)
	go pipe(b, a)
	<-done
	// One side finished: give the other a little time, then close both.
	t := time.NewTimer(60 * time.Second)
	select {
	case <-done:
	case <-t.C:
	}
	t.Stop()
	a.Close()
	b.Close()
}

func (d *directSink) handleUDP(r *udp.ForwarderRequest) {
	id := r.ID()
	dst := addrPort(id.LocalAddress, id.LocalPort)
	var wq waiter.Queue
	ep, terr := r.CreateEndpoint(&wq)
	if terr != nil {
		return
	}
	in := gonet.NewUDPConn(&wq, ep)
	// The forwarder calls this inline: relay in the background.
	go relayUDP(in, dst)
}

func relayUDP(in *gonet.UDPConn, dst netip.AddrPort) {
	out, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(dst))
	if err != nil {
		diag.udpDialFailed.Add(1)
		diag.problem("UDP to %s failed: %v", dst, err)
		in.Close()
		return
	}
	idle := 120 * time.Second
	if dst.Port() == 53 {
		idle = 20 * time.Second
	}
	go func() {
		buf := make([]byte, 65535)
		for {
			in.SetReadDeadline(time.Now().Add(idle))
			n, err := in.Read(buf)
			if err != nil {
				break
			}
			if _, err := out.Write(buf[:n]); err != nil {
				break
			}
		}
		in.Close()
		out.Close()
	}()
	buf := make([]byte, 65535)
	for {
		out.SetReadDeadline(time.Now().Add(idle))
		n, err := out.Read(buf)
		if err != nil {
			break
		}
		if _, err := in.Write(buf[:n]); err != nil {
			break
		}
	}
	in.Close()
	out.Close()
}
