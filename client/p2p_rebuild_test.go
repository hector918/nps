package client

import (
	"net"
	"testing"
	"time"

	"ehang.io/nps-mux"
	"ehang.io/nps/lib/config"
)

// resetP2PGlobals puts the package-level p2p state back to its zero value so
// one test's state cannot leak into another's.
func resetP2PGlobals(t *testing.T) {
	t.Cleanup(func() {
		lock.Lock()
		udpConn = nil
		muxSession = nil
		p2pNetBridge = nil
		udpConnStatus = false
		udpMonitorStop = nil
		p2pGeneration = 0
		lock.Unlock()
	})
}

// A reconnect of the main connection used to leave the old p2p session's
// state (udpConn, muxSession, udpConnStatus) untouched: the server forgets
// the pairing as soon as the connection drops, but nothing here noticed.
// CloseLocalServer, which StartFromFile calls on every reconnect before
// starting the next cycle, must clear it so the next cycle rebuilds instead
// of reusing a session the server no longer knows about.
//
// muxSession itself is left nil here rather than a live *nps_mux.Mux: closing
// one still races its own background goroutines over window.closeOp and
// conn.isClose, two more unsynchronized close flags in nps-mux documented in
// fair_test.go's skip-under-race comment. (Mux.IsClose/connQueue.stop, the
// ones this change's own code depends on, are now atomic and fixed; these
// two are a separate, pre-existing issue, not exercised here.)
func TestCloseLocalServerResetsP2PState(t *testing.T) {
	resetP2PGlobals(t)

	c1, c2 := net.Pipe()
	defer c2.Close()

	lock.Lock()
	udpConn = c1
	p2pNetBridge = &p2pBridge{}
	udpConnStatus = true
	udpMonitorStop = make(chan struct{})
	stop := udpMonitorStop
	genBefore := p2pGeneration
	lock.Unlock()

	CloseLocalServer()

	select {
	case <-stop:
	default:
		t.Error("CloseLocalServer did not stop the previous cycle's p2p monitors")
	}
	if _, err := c2.Read(make([]byte, 1)); err == nil {
		t.Error("udpConn was not actually closed")
	}
	lock.RLock()
	defer lock.RUnlock()
	if udpConn != nil {
		t.Error("udpConn survived CloseLocalServer")
	}
	if muxSession != nil {
		t.Error("muxSession survived CloseLocalServer")
	}
	if p2pNetBridge != nil {
		t.Error("p2pNetBridge survived CloseLocalServer")
	}
	if udpConnStatus {
		t.Error("udpConnStatus is still true after CloseLocalServer")
	}
	if p2pGeneration == genBefore {
		t.Error("p2pGeneration was not bumped: a straggler from this cycle could still resurrect a stale session")
	}
}

// newUdpConn's dial and handshake have no deadline, so a straggler from a
// cycle CloseLocalServer already reset can still be in flight; when it
// finally finishes, publishP2PSession must discard what it built rather than
// resurrect a p2p session paired against a connection the server has since
// forgotten, and must close what it is discarding rather than leak it.
func TestPublishP2PSessionDiscardsAStaleGeneration(t *testing.T) {
	resetP2PGlobals(t)

	lock.Lock()
	p2pGeneration = 5
	lock.Unlock()

	// Not read from: a live mux pings its peer right from construction
	// (Mux.ping's first, unconditional sendPing), so a byte read from c2
	// straight after could be that ping rather than evidence of anything
	// about the close below.
	c1, _ := net.Pipe()
	m := nps_mux.NewMux(c1, "tcp", 1)
	publishP2PSession(4, c1, m) // gen 4: the cycle this dial started in, already moved past

	if !m.IsClosed() {
		t.Error("the discarded session's mux was not closed")
	}
	lock.RLock()
	defer lock.RUnlock()
	if udpConn != nil {
		t.Error("a stale-generation session was published as udpConn")
	}
	if muxSession != nil {
		t.Error("a stale-generation session was published as muxSession")
	}
}

// The matching generation is the ordinary case: it must publish.
func TestPublishP2PSessionPublishesACurrentGeneration(t *testing.T) {
	resetP2PGlobals(t)

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	publishP2PSession(0, c1, nil)

	lock.RLock()
	defer lock.RUnlock()
	if udpConn != c1 {
		t.Error("a current-generation session was not published")
	}
}

// After CloseLocalServer resets the p2p state on a reconnect (see above),
// muxSession is nil and udpConnStatus is false, exactly like before this
// connection cycle's p2p link has ever been built once. handleUdpMonitor must
// still pick that up on its own next tick and try to rebuild, with no new
// local connection needed to trip over anything.
func TestHandleUdpMonitorRebuildsWithNoMuxSession(t *testing.T) {
	resetP2PGlobals(t)

	lock.Lock()
	udpConn = nil
	muxSession = nil
	udpConnStatus = true // the stuck state CloseLocalServer no longer leaves behind
	lock.Unlock()

	// Nothing listens here, so the rebuild attempts handleUdpMonitor makes
	// once it notices will fail fast; that's fine, what this test checks is
	// that it notices at all.
	cfg := &config.CommonConfig{Server: "127.0.0.1:1", Tp: "tcp"}
	l := &config.LocalServer{Password: "irrelevant"}
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		handleUdpMonitor(cfg, l, stop, 0)
		close(done)
	}()
	// Runs before resetP2PGlobals's cleanup (t.Cleanup is LIFO): the
	// goroutine above reads udpConn with no lock on its hot path, so it must
	// have actually returned before that cleanup starts writing to it.
	t.Cleanup(func() {
		close(stop)
		<-done
	})

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		lock.RLock()
		status := udpConnStatus
		lock.RUnlock()
		if !status {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("handleUdpMonitor never noticed the dead mux: udpConnStatus is still true")
}

// stop must actually stop the loop, or every reconnect leaks one of these
// goroutines forever.
func TestHandleUdpMonitorStopsOnSignal(t *testing.T) {
	resetP2PGlobals(t)

	cfg := &config.CommonConfig{Server: "127.0.0.1:1", Tp: "tcp"}
	l := &config.LocalServer{Password: "irrelevant"}
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		handleUdpMonitor(cfg, l, stop, 0)
		close(done)
	}()
	close(stop)
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("handleUdpMonitor did not return after stop was closed")
	}
}
