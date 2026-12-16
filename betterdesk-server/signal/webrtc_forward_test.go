package signal

import (
	"net"
	"testing"
	"time"

	"github.com/unitronix/betterdesk-server/codec"
	"github.com/unitronix/betterdesk-server/config"
	cryptopkg "github.com/unitronix/betterdesk-server/crypto"
	"github.com/unitronix/betterdesk-server/peer"
	pb "github.com/unitronix/betterdesk-server/proto"
)

// Recent RustDesk clients negotiate a WebRTC transport. The rendezvous server
// must carry the SDP offer/answer and trickle-ICE candidates between peers.
// A server whose proto drops those fields still lets a new client reach an old
// one (which never sends them) but breaks new<->new sessions.
func TestHandlePunchHoleRequestTCPForwardsWebRTCSDPOffer(t *testing.T) {
	srv, _ := newTestSignalServer(t, config.EnrollmentModeOpen)
	srv.cfg.P2PFirst = false
	srv.localIP.Store("198.51.100.20")

	recv, targetAddr := attachTestUDPPair(t, srv)
	putOnlinePeer(srv, "WSRTCTG01", targetAddr.IP.String(), targetAddr.Port, peer.ConnUDP)
	putOnlinePeer(srv, "WSRTCINIT", "203.0.113.61", 51000, peer.ConnTCP)

	const offer = "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n"

	srv.handlePunchHoleRequestTCP(&pb.PunchHoleRequest{
		Id:             "WSRTCTG01",
		WebrtcSdpOffer: offer,
		SwitchCode:     "SW1",
	}, udpAddr("203.0.113.61", 51000))

	msg := readUDPRendezvous(t, recv)
	ph := msg.GetPunchHole()
	if ph == nil {
		t.Fatalf("expected PunchHole at target, got %+v", msg)
	}
	if ph.GetWebrtcSdpOffer() != offer {
		t.Fatalf("webrtc_sdp_offer = %q, want the offer forwarded verbatim", ph.GetWebrtcSdpOffer())
	}
}

func TestHandlePunchHoleSentForwardsWebRTCSDPAnswer(t *testing.T) {
	srv, _ := newTestSignalServer(t, config.EnrollmentModeOpen)
	srv.localIP.Store("198.51.100.20")

	// Real loopback socket standing in for the initiator, so the response can
	// actually be delivered and inspected.
	initiator, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen initiator: %v", err)
	}
	t.Cleanup(func() { initiator.Close() })
	initiatorAddr := initiator.LocalAddr().(*net.UDPAddr)

	send, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen send: %v", err)
	}
	t.Cleanup(func() { send.Close() })
	srv.udpConn = send

	putOnlinePeer(srv, "WSRTCINI01", initiatorAddr.IP.String(), initiatorAddr.Port, peer.ConnUDP)

	const answer = "v=0\r\no=- 2 2 IN IP4 127.0.0.1\r\na=fingerprint:sha-256 AB:CD\r\n"

	srv.handlePunchHoleSent(&pb.PunchHoleSent{
		Id:              "WSRTCINI01",
		SocketAddr:      cryptopkg.EncodeAddr(initiatorAddr),
		WebrtcSdpAnswer: answer,
	}, udpAddr("203.0.113.80", 52100), true)

	msg := readUDPRendezvous(t, initiator)
	phr := msg.GetPunchHoleResponse()
	if phr == nil {
		t.Fatalf("expected PunchHoleResponse at initiator, got %+v", msg)
	}
	if phr.GetWebrtcSdpAnswer() != answer {
		t.Fatalf("webrtc_sdp_answer = %q, want the answer forwarded verbatim", phr.GetWebrtcSdpAnswer())
	}
}

func TestICECandidateMetadata(t *testing.T) {
	for _, tt := range []struct {
		candidate               string
		kind, family, transport string
	}{
		{`{"candidate":"candidate:1234 1 udp 1 2001:db8::10 40000 typ relay raddr :: rport 0","sdpMid":"0"}`, "relay", "ipv6", "udp"},
		{`{"candidate":"broken"`, "unknown", "unknown", "unknown"},
		{"candidate:1 1 udp 1 203.0.113.90 50000 typ srflx raddr 10.0.0.1 rport 1234", "srflx", "ipv4", "udp"},
		{"a=candidate:2 1 TCP 1 2001:db8::1 9 typ host tcptype active", "host", "ipv6", "tcp"},
		{"candidate:3 1 udp 1 hidden.local 50000 typ host", "host", "mdns", "udp"},
		{"candidate:4 1 secret 1 hidden.example 50000 typ secret", "unknown", "unknown", "unknown"},
		{"candidate:secret", "unknown", "unknown", "unknown"},
	} {
		kind, family, transport := iceCandidateMetadata(tt.candidate)
		if kind != tt.kind || family != tt.family || transport != tt.transport {
			t.Errorf("metadata for %q = %s/%s/%s, want %s/%s/%s", tt.candidate,
				kind, family, transport, tt.kind, tt.family, tt.transport)
		}
	}
}

func TestHandleIceCandidateForwardsToTargetPeer(t *testing.T) {
	srv, _ := newTestSignalServer(t, config.EnrollmentModeOpen)

	recv, targetAddr := attachTestUDPPair(t, srv)
	putOnlinePeer(srv, "ICETARGET1", targetAddr.IP.String(), targetAddr.Port, peer.ConnUDP)

	srv.handleIceCandidate(&pb.IceCandidate{
		Id:         "ICETARGET1",
		SessionKey: "sess-1",
		Candidate:  "candidate:1 1 UDP 2130706431 203.0.113.90 50000 typ host",
	}, "")

	msg := readUDPRendezvous(t, recv)
	ice := msg.GetIceCandidate()
	if ice == nil {
		t.Fatalf("expected IceCandidate at target, got %+v", msg)
	}
	if ice.GetCandidate() == "" || ice.GetSessionKey() != "sess-1" {
		t.Fatalf("ice candidate not forwarded verbatim: %+v", ice)
	}
}

func TestHandleIceCandidateIgnoresUnknownTarget(t *testing.T) {
	srv, _ := newTestSignalServer(t, config.EnrollmentModeOpen)
	// Must not panic or allocate pending state for a missing peer.
	srv.handleIceCandidate(&pb.IceCandidate{Id: "NOSUCHPEER", Candidate: "candidate:x"}, "")
	srv.handleIceCandidate(&pb.IceCandidate{}, "")
}

type iceTestConn struct {
	net.Conn
	remote net.Addr
}

func (c iceTestConn) RemoteAddr() net.Addr { return c.remote }

func TestICECandidatesKeepSignalConnectionAndReturnToOffer(t *testing.T) {
	srv, _ := newTestSignalServer(t, config.EnrollmentModeOpen)
	recv, target := attachTestUDPPair(t, srv)
	putOnlinePeer(srv, "ICETARGET1", target.IP.String(), target.Port, peer.ConnUDP)
	addr := udpAddr("203.0.113.61", 51000)
	putOnlinePeer(srv, "ICEINIT1", addr.IP.String(), addr.Port, peer.ConnTCP)
	client, server := net.Pipe()
	t.Cleanup(func() { client.Close(); server.Close() })
	if err := client.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	key := normalizeAddrKey(addr.String())
	go func() {
		defer server.Close()
		srv.handlePlainTCPConn(iceTestConn{Conn: server, remote: addr}, key, &pb.RendezvousMessage{
			Union: &pb.RendezvousMessage_PunchHoleRequest{PunchHoleRequest: &pb.PunchHoleRequest{
				Id: "ICETARGET1", WebrtcSdpOffer: "offer",
			}},
		})
	}()
	defer srv.cancelPunchFallback(key)
	punch := readUDPRendezvous(t, recv).GetPunchHole()
	if punch == nil {
		t.Fatal("expected authorized WebRTC punch")
	}
	packet := func(ice *pb.IceCandidate) *pb.RendezvousMessage {
		return &pb.RendezvousMessage{Union: &pb.RendezvousMessage_IceCandidate{IceCandidate: ice}}
	}
	for _, candidate := range []string{"first", "second"} {
		if err := codec.WriteRawProto(client, packet(&pb.IceCandidate{Id: "ICETARGET1", SessionKey: "test", Candidate: candidate})); err != nil {
			t.Fatal(err)
		}
		if got := readUDPRendezvous(t, recv).GetIceCandidate().GetCandidate(); got != candidate {
			t.Fatalf("outbound candidate = %q, want %q", got, candidate)
		}
	}
	answer := &pb.IceCandidate{SocketAddr: punch.SocketAddr, SessionKey: "test", Candidate: "answer"}
	go func() {
		srv.handleIceCandidate(&pb.IceCandidate{SocketAddr: punch.SocketAddr, SessionKey: "test", Candidate: "wrong source"}, "203.0.113.99:52000")
		srv.handleIceCandidate(answer, target.String())
	}()
	got, err := codec.ReadRawProto(client, time.Second)
	if err != nil || got.GetIceCandidate().GetCandidate() != "answer" {
		t.Fatalf("return candidate = %v, %v", got, err)
	}
}
