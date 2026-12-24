// SPDX-FileCopyrightText: 2026 Forsway Scandinavia AB
// SPDX-License-Identifier: Apache-2.0

package producer

import (
	"net"
	"testing"
	"time"

	"github.com/omec-project/nas/v2/nasMessage"
	"github.com/omec-project/smf/context"
	"github.com/omec-project/smf/factory"
	"github.com/omec-project/smf/pfcp/udp"
	"github.com/wmnsk/go-pfcp/ie"
	"github.com/wmnsk/go-pfcp/message"
)

// A transaction goroutine started by SendPfcp is not tied to any test's lifecycle. At the
// production retry timings it can easily outlive the sub-second test that spawned it and later
// touch memory the runtime has since reused for an unrelated test's stack -- a real race the
// detector reports between two logically unrelated tests. Shortening the timings here bounds how
// long such a leaked goroutine can stay alive.
func init() {
	udp.SetRetryTimingForTest(1, time.Millisecond, time.Millisecond)
}

// The whole mechanism rests on one thing: a restored session must be sent as a session
// ESTABLISHMENT, not a modification. A restarted UPF holds no session, so a modification addressed
// to a session identifier it never issued is either rejected or, worse, applied to unrelated state.
//
// Nothing else in the suite looks at what actually goes on the wire, so this stands up a PFCP
// socket for the SMF and a listener standing in for the UPF, and reads the message type off it.
func TestARestoredSessionIsSentAsAnEstablishmentNotAModification(t *testing.T) {
	nativeDatapath(t)
	upfConn, upfPort := listenLoopback(t)
	startSmfPfcpSocket(t)

	upf := context.NewUPF(context.NewNodeID("127.0.0.1"), nil)
	t.Cleanup(func() { context.RemoveUPFNodeByNodeID(upf.NodeID) })
	upf.UPFStatus = context.AssociatedSetUpSuccess
	upf.Port = upfPort
	upf.RecoveryTimeStamp = context.RecoveryTimeStamp{RecoveryTimeStamp: time.Now()}
	// The N3 interface the RAN was told to send to. Without it the tunnel cannot be pinned.
	upf.N3Interfaces = []context.UPFInterfaceInfo{{
		NetworkInstance:       "internet",
		IPv4EndPointAddresses: []net.IP{net.ParseIP("192.168.252.3")},
	}}

	smContext, wantPDRID, wantTEID := sessionWithDataPath(t, "imsi-208930000000901", 1, upf)

	// A session that is currently established: the UPF has issued an identifier for it. Left as it
	// is, the activation path would send a modification.
	pfcpCtx := smContext.PFCPContext["127.0.0.1"]
	pfcpCtx.RemoteSEID = 0xBEEF

	if reissue(smContext, *context.NewNodeID("127.0.0.1"), "127.0.0.1") != reissueSent {
		t.Fatalf("the session was not re-issued")
	}

	msg := readPfcp(t, upfConn)
	if got, want := msg.MessageType(), message.MsgTypeSessionEstablishmentRequest; got != want {
		t.Fatalf("the restarted UPF received message type %d, want %d (session establishment). "+
			"A modification names a session the restarted UPF never created.", got, want)
	}

	// The rules go back with the identifiers the SMF already holds. They mean something to a UPF
	// only while it holds the rules they name, and a restarted one holds none, so carrying them
	// over is both safe and what keeps every existing reference to a rule valid.
	establishment, ok := msg.(*message.SessionEstablishmentRequest)
	if !ok {
		t.Fatalf("unexpected message shape %T", msg)
	}
	if len(establishment.CreatePDR) == 0 {
		t.Fatalf("the establishment carried no Create PDR, so nothing was re-installed")
	}
	pdrID, err := establishment.CreatePDR[0].PDRID()
	if err != nil {
		t.Fatalf("reading the PDR ID back: %v", err)
	}
	if pdrID != wantPDRID {
		t.Errorf("the re-installed PDR is %d, want %d; restoration renumbered a rule it should have "+
			"carried over, leaving every reference the SMF holds pointing at the old value", pdrID, wantPDRID)
	}

	// The uplink tunnel must be named, not re-chosen. If the CHOOSE flag is still set the UPF
	// allocates a second TEID, the RAN is never told, and every uplink packet keeps arriving on the
	// old one and misses the rule table -- which is what the cluster showed.
	pdi, err := establishment.CreatePDR[0].PDI()
	if err != nil {
		t.Fatalf("reading the PDI back: %v", err)
	}
	var fteid *ie.IE
	for _, child := range pdi {
		if child.Type == ie.FTEID {
			fteid = child
		}
	}
	if fteid == nil {
		t.Fatalf("the re-installed PDR carries no F-TEID, so the UPF has nothing to match uplink on")
	}
	f, err := fteid.FTEID()
	if err != nil {
		t.Fatalf("parsing the F-TEID: %v", err)
	}
	if f.HasCh() {
		t.Errorf("the F-TEID still has the CHOOSE flag set, so the restarted UPF will allocate a new " +
			"tunnel the RAN knows nothing about")
	}
	if f.TEID != wantTEID {
		t.Errorf("the re-installed tunnel is TEID %#x, want %#x — the one the RAN is sending on", f.TEID, wantTEID)
	}
}

// nativeDatapath selects the PFCP datapath rather than the adapter, which would post the message to
// an HTTP endpoint instead of putting it on the wire.
func nativeDatapath(t *testing.T) {
	t.Helper()
	enabled := false
	factory.SmfConfig = factory.Config{
		Configuration: &factory.Configuration{
			KafkaInfo:        factory.KafkaInfo{EnableKafka: &enabled},
			EnableUpfAdapter: false,
		},
	}
}

func listenLoopback(t *testing.T) (*net.UDPConn, uint16) {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("standing in for the UPF: %v", err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn, uint16(conn.LocalAddr().(*net.UDPAddr).Port)
}

// startSmfPfcpSocket gives the SMF a real socket to send from, which the send path takes from the
// package-level server rather than opening per message. What it receives is matched to the
// transactions it sent and then dropped.
func startSmfPfcpSocket(t *testing.T) {
	t.Helper()
	startSmfPfcpSocketDispatching(t, func(*udp.Message) {})
}

// startSmfPfcpSocketDispatching is startSmfPfcpSocket handing what the socket receives to dispatch.
// A response reaches dispatch only once it has been matched to the transaction it answers.
//
// The cleanup is registered before anything shared is changed, so a failure part way -- every port
// reserved below can be taken before Run binds it -- leaves no later test with this one's node ID,
// port, server or start time. It closes only the server this call started.
func startSmfPfcpSocketDispatching(t *testing.T, dispatch func(*udp.Message)) {
	t.Helper()
	self := context.SMF_Self()
	cpNodeID, pfcpPort := self.CPNodeID, self.PFCPPort
	// Run also stamps the start time the SMF sends as its PFCP recovery time stamp, so it is restored
	// with the server it belongs to.
	prevServer, prevStartTime := udp.GetServer(), udp.GetServerStartTime()
	var started *udp.PfcpServer
	t.Cleanup(func() {
		// A transaction goroutine started by a send in this test is not tied to the test's
		// lifecycle, and its error handler reads factory.SmfConfig, which a later test rewrites --
		// a race the detector reports between the two. Drain them before returning, then take the
		// server down so it does not linger into a later test and make that one send real packets
		// (and leak its own such goroutines) too.
		udp.WaitForAllTransactions()
		if started != nil {
			started.Conn.Close()
			<-started.Done // the read loop has observed the close and returned
		}
		udp.SetServer(prevServer)
		udp.SetServerStartTime(prevStartTime)
		self.CPNodeID, self.PFCPPort = cpNodeID, pfcpPort
	})

	// A port is reserved by binding it and letting it go, so another process -- go test runs packages
	// side by side -- can take it before Run binds it. Run then logs, leaves the server as it was, and
	// another port is tried. Run is not given port 0 instead: the server matches responses against
	// the address it was configured with, which would then name no port.
	const attempts = 5
	for range attempts {
		free, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
		if err != nil {
			t.Fatalf("reserving a port for the SMF: %v", err)
		}
		port := free.LocalAddr().(*net.UDPAddr).Port
		free.Close()

		self.CPNodeID = *context.NewNodeID("127.0.0.1")
		self.PFCPPort = port
		// Run binds the socket before it returns, so anything sent from here on is sent from it.
		udp.Run(dispatch)
		if server := udp.GetServer(); server != prevServer && server != nil && server.Conn != nil {
			started = server
			return
		}
	}
	t.Fatalf("the SMF's PFCP socket did not start in %d attempts; each port reserved for it was taken first", attempts)
}

func readPfcp(t *testing.T, conn *net.UDPConn) message.Message {
	t.Helper()
	if err := conn.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatalf("setting a read deadline: %v", err)
	}
	buf := make([]byte, 4096)
	n, _, err := conn.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("the restarted UPF received nothing: %v", err)
	}
	msg, err := message.Parse(buf[:n])
	if err != nil {
		t.Fatalf("parsing what the UPF received: %v", err)
	}
	return msg
}

// sessionWithDataPath builds a session with one activated data path anchored on the given UPF, so
// the activation path has rules to send.
func sessionWithDataPath(t *testing.T, supi string, psi int32, upf *context.UPF) (*context.SMContext, uint16, uint32) {
	t.Helper()
	pdr, err := upf.AddPDR()
	if err != nil {
		t.Fatalf("allocating a PDR: %v", err)
	}
	// What ActivateUpLinkTunnel builds: the CHOOSE flag set, asking the UPF to allocate the tunnel.
	// Restoration has to turn this into a named tunnel, and a bare PDR would not exercise that.
	pdr.PDI.SourceInterface = context.SourceInterface{InterfaceValue: context.SourceInterfaceAccess}
	pdr.PDI.LocalFTeid = &context.FTEID{Ch: true}

	smContext := context.NewSMContext(supi, psi)
	// Registered after the UPF's, so it runs before it: no session is left pointing at a UPF the
	// registry no longer holds, for a later restoration sweep to find. Its transactions are drained
	// first, since their handlers look the session up.
	t.Cleanup(func() {
		udp.WaitForAllTransactions()
		context.RemoveSMContext(smContext.Ref)
	})
	// The N3 address is resolved per session type, the same way the N2 setup resolves it.
	smContext.SelectedPDUSessionType = nasMessage.PDUSessionTypeIPv4
	smContext.Tunnel = &context.UPTunnel{
		DataPathPool: context.DataPathPool{
			1: &context.DataPath{
				Activated:     true,
				IsDefaultPath: true,
				FirstDPNode: &context.DataPathNode{
					UPF:          upf,
					UpLinkTunnel: &context.GTPTunnel{TEID: 0x1234, PDR: map[string]*context.PDR{"default": pdr}},
				},
			},
		},
	}
	smContext.SMLock.Lock()
	smContext.PFCPContext[upf.NodeID.ResolveNodeIdToIp().String()] = &context.PFCPSessionContext{
		NodeID:    upf.NodeID,
		LocalSEID: 4321,
	}
	smContext.SMLock.Unlock()
	return smContext, pdr.PDRID, 0x1234
}
