package client

import (
	"ehang.io/nps-mux"
	"errors"
	"net"
	"net/http"
	"runtime"
	"sync"
	"time"

	"ehang.io/nps/lib/common"
	"ehang.io/nps/lib/config"
	"ehang.io/nps/lib/conn"
	"ehang.io/nps/lib/crypt"
	"ehang.io/nps/lib/file"
	"ehang.io/nps/server/proxy"
	"github.com/astaxie/beego/logs"
	"github.com/xtaci/kcp-go"
)

var (
	LocalServer   []*net.TCPListener
	udpConn       net.Conn
	muxSession    *nps_mux.Mux
	fileServer    []*http.Server
	p2pNetBridge  *p2pBridge
	lock          sync.RWMutex
	udpConnStatus bool

	// udpMonitorStop is closed by CloseLocalServer to stop every p2p monitor
	// goroutine started this connection cycle; nil between cycles. Without it
	// StartFromFile's reconnect loop (client/control.go's "re:" label), which
	// calls StartLocalServer again on every reconnect, would start a new
	// handleUdpMonitor each time and never stop the old ones.
	udpMonitorStop chan struct{}

	// p2pGeneration counts connection cycles; CloseLocalServer bumps it.
	// newUdpConn is handed the generation current when it was asked to dial,
	// and will not publish what it builds if that has since moved on: its
	// dial has no deadline, so a straggler from a cycle CloseLocalServer
	// already reset can still be in flight, about to resurrect a p2p session
	// paired against a connection the server has since forgotten.
	p2pGeneration int64
)

type p2pBridge struct {
}

func (p2pBridge *p2pBridge) SendLinkInfo(clientId int, link *conn.Link, t *file.Tunnel) (target net.Conn, err error) {
	// Snapshotted once, under lock, and used throughout: muxSession can now be
	// nilled out by CloseLocalServer on a reconnect (see below), and reading
	// the global again right before NewConn() would let that happen in
	// between, calling NewConn on a nil *Mux and panicking the process.
	var m *nps_mux.Mux
	for i := 0; ; i++ {
		lock.RLock()
		m = muxSession
		lock.RUnlock()
		if m != nil {
			break
		}
		if i >= 20 {
			err = errors.New("p2pBridge:too many times to get muxSession")
			logs.Error(err)
			return
		}
		runtime.Gosched() // waiting for another goroutine establish the mux connection
	}
	nowConn, err := m.NewConn()
	if err != nil {
		clearIfCurrent(m, func() { udpConn = nil })
		return nil, err
	}
	if _, err := conn.NewConn(nowConn).SendInfo(link, ""); err != nil {
		clearIfCurrent(m, func() { udpConnStatus = false })
		return nil, err
	}
	return nowConn, nil
}

// clearIfCurrent runs clear, under lock, only if m is still the current p2p
// session: a reconnect can have torn it down and published a fresh, healthy
// one while the caller's own attempt against m was in flight, and a failure
// against the old one says nothing about that new one.
func clearIfCurrent(m *nps_mux.Mux, clear func()) {
	lock.Lock()
	if muxSession == m {
		clear()
	}
	lock.Unlock()
}

func CloseLocalServer() {
	closeSecretLinks()
	lock.Lock()
	if udpMonitorStop != nil {
		close(udpMonitorStop)
		udpMonitorStop = nil
	}
	// The server forgets a p2p pairing as soon as this connection drops, so a
	// stale udpConn/muxSession from before must not survive into the next
	// one: force the next StartLocalServer cycle to rebuild from scratch
	// instead of waiting for a local connection to trip over the old session.
	// Snapshotted and cleared here, closed after unlock below: Mux.Close()
	// does real work (closing every open stream), and holding the lock
	// across it would stall SendLinkInfo/handleUdpMonitor/handleP2PVisitor
	// for no reason, same as for closingListeners/closingFileServers below.
	closingMux := muxSession
	closingConn := udpConn
	udpConn = nil
	muxSession = nil
	p2pNetBridge = nil
	udpConnStatus = false
	p2pGeneration++
	// Snapshotted and cleared here, under the same lock StartLocalServer and
	// startLocalFileServer append under: closed and nilled out below, so a
	// listener one of them is mid-appending right now is neither lost from
	// the slice nor raced over the slice header.
	closingListeners := LocalServer
	LocalServer = nil
	closingFileServers := fileServer
	fileServer = nil
	lock.Unlock()
	if closingMux != nil {
		// Closing the mux already closes closingConn, the connection it was
		// built on (nps-mux/mux.go's Close): the two are set together
		// everywhere in production code, so the else below is not reachable
		// today, but cheap enough to keep as a guard against a future write
		// path that breaks that invariant.
		_ = closingMux.Close()
	} else if closingConn != nil {
		_ = closingConn.Close()
	}
	for _, v := range closingListeners {
		v.Close()
	}
	for _, v := range closingFileServers {
		v.Close()
	}
}

func startLocalFileServer(config *config.CommonConfig, t *file.Tunnel, vkey string) {
	remoteConn, err := NewConn(config.Tp, vkey, config.Server, common.WORK_FILE, config.ProxyUrl)
	if err != nil {
		logs.Error("Local connection server failed ", err.Error())
		return
	}
	srv := &http.Server{
		Handler: http.StripPrefix(t.StripPre, http.FileServer(http.Dir(t.LocalPath))),
	}
	logs.Info("start local file system, local path %s, strip prefix %s ,remote port %s ", t.LocalPath, t.StripPre, t.Ports)
	lock.Lock()
	fileServer = append(fileServer, srv)
	lock.Unlock()
	listener := nps_mux.NewMux(remoteConn.Conn, common.CONN_TCP, config.DisconnectTime)
	logs.Error(srv.Serve(listener))
}

func StartLocalServer(l *config.LocalServer, config *config.CommonConfig) error {
	if l.Type != "secret" {
		lock.Lock()
		if udpMonitorStop == nil {
			udpMonitorStop = make(chan struct{})
		}
		stop := udpMonitorStop
		gen := p2pGeneration
		lock.Unlock()
		go handleUdpMonitor(config, l, stop, gen)
	}
	task := &file.Tunnel{
		Port:     l.Port,
		ServerIp: "0.0.0.0",
		Status:   true,
		Client: &file.Client{
			Cnf: &file.Config{
				U:        "",
				P:        "",
				Compress: config.Client.Cnf.Compress,
			},
			Status:    true,
			RateLimit: 0,
			Flow:      &file.Flow{},
		},
		Flow:   &file.Flow{},
		Target: &file.Target{},
	}
	switch l.Type {
	case "p2ps":
		logs.Info("successful start-up of local socks5 monitoring, port", l.Port)
		return proxy.NewSock5ModeServer(p2pNetBridge, task).Start()
	case "p2pt":
		logs.Info("successful start-up of local tcp trans monitoring, port", l.Port)
		return proxy.NewTunnelModeServer(proxy.HandleTrans, p2pNetBridge, task).Start()
	case "p2p", "secret":
		listener, err := net.ListenTCP("tcp", &net.TCPAddr{net.ParseIP("0.0.0.0"), l.Port, ""})
		if err != nil {
			logs.Error("local listener startup failed port %d, error %s", l.Port, err.Error())
			return err
		}
		lock.Lock()
		LocalServer = append(LocalServer, listener)
		lock.Unlock()
		if l.Type == "secret" {
			startSecretLinks(config, l) // up before the first connection comes
		}
		logs.Info("successful start-up of local tcp monitoring, port", l.Port)
		conn.Accept(listener, func(c net.Conn) {
			logs.Trace("new %s connection", l.Type)
			if l.Type == "secret" {
				handleSecret(c, config, l)
			} else if l.Type == "p2p" {
				handleP2PVisitor(c, config, l)
			}
		})
	}
	return nil
}

func handleUdpMonitor(config *config.CommonConfig, l *config.LocalServer, stop <-chan struct{}, gen int64) {
	ticker := time.NewTicker(time.Second * 1)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			// The mux pings its peer on its own and marks itself closed when
			// the peer stops answering, but nothing was watching for that: a
			// dead muxSession left udpConnStatus true forever, so this loop
			// never tried to rebuild and handleP2PVisitor kept handing new
			// connections to a session that looked fine from here but could
			// not actually deliver anything.
			lock.Lock()
			// udpConn and muxSession move together everywhere except
			// SendLinkInfo's own udpConn-only reset on a single failed
			// NewConn(): that leaves muxSession open (one slow stream open
			// does not mean the mux is dead) but udpConn nil, which
			// handleP2PVisitor reads as permanently dead with nothing here
			// to ever notice and rebuild without this check.
			if udpConnStatus && (udpConn == nil || muxSession == nil || muxSession.IsClosed()) {
				logs.Warn("p2p link to the server went down, rebuilding")
				udpConnStatus = false
			}
			needRebuild := !udpConnStatus
			if needRebuild {
				udpConn = nil
			}
			lock.Unlock()
			if needRebuild {
				tmpConn, err := common.GetLocalUdpAddr()
				if err != nil {
					// Transient (a momentary interface/routing hiccup);
					// ending the goroutine over it would stop p2p from ever
					// rebuilding again for the rest of this connection, not
					// just this one tick.
					logs.Error(err)
					continue
				}
				for i := 0; i < 10; i++ {
					select {
					case <-stop:
						return
					default:
					}
					logs.Notice("try to connect to the server", i+1)
					newUdpConn(tmpConn.LocalAddr().String(), config, l, gen)
					lock.Lock()
					up := udpConn != nil
					if up {
						udpConnStatus = true
					}
					lock.Unlock()
					if up {
						logs.Info("p2p link to the server is up")
						break
					}
				}
			}
		}
	}
}

func handleSecret(localTcpConn net.Conn, config *config.CommonConfig, l *config.LocalServer) {
	// On a link if one is up, which saves everything a new connection costs;
	// otherwise, or if the link turns out to be broken, a connection of its own.
	if links := linksOf(l); links != nil {
		if st, ok := links.open(); ok {
			if _, err := st.Write([]byte(crypt.Md5(l.Password))); err == nil {
				conn.CopyWaitGroup(st, localTcpConn, false, false, nil, nil, false, nil)
				return
			}
			st.Close()
		}
	}
	remoteConn, err := NewConn(config.Tp, config.VKey, config.Server, common.WORK_SECRET, config.ProxyUrl)
	if err != nil {
		logs.Error("Local connection server failed ", err.Error())
		localTcpConn.Close()
		return
	}
	if _, err := remoteConn.Write([]byte(crypt.Md5(l.Password))); err != nil {
		logs.Error("Local connection server failed ", err.Error())
		localTcpConn.Close()
		return
	}
	conn.CopyWaitGroup(remoteConn.Conn, localTcpConn, false, false, nil, nil, false, nil)
}

func handleP2PVisitor(localTcpConn net.Conn, config *config.CommonConfig, l *config.LocalServer) {
	lock.RLock()
	dead := udpConn == nil || muxSession == nil || muxSession.IsClosed()
	lock.RUnlock()
	if dead {
		logs.Notice("new conn, P2P can not penetrate successfully, traffic will be transferred through the server")
		handleSecret(localTcpConn, config, l)
		return
	}
	logs.Trace("start trying to connect with the server")
	//TODO just support compress now because there is not tls file in client packages
	link := conn.NewLink(common.CONN_TCP, l.Target, false, config.Client.Cnf.Compress, localTcpConn.LocalAddr().String(), false)
	if target, err := p2pNetBridge.SendLinkInfo(0, link, nil); err != nil {
		// SendLinkInfo already reset udpConn/udpConnStatus itself, and only
		// if the session it tried is still the current one: doing it again
		// unconditionally here would undo that guard and could tear down a
		// different, healthy session a concurrent rebuild just published.
		logs.Error(err)
		return
	} else {
		conn.CopyWaitGroup(target, localTcpConn, false, config.Client.Cnf.Compress, nil, nil, false, nil)
	}
}

func newUdpConn(localAddr string, config *config.CommonConfig, l *config.LocalServer, gen int64) {
	// The lock covers only the final assignment below, not the dial and
	// handshake above: those have no deadline and can run long against a
	// server that is slow or gone, and CloseLocalServer (run on every
	// reconnect) needs this same lock just to reset a few fields, not to wait
	// out however long a handshake in flight happens to take.
	remoteConn, err := NewConn(config.Tp, config.VKey, config.Server, common.WORK_P2P, config.ProxyUrl)
	if err != nil {
		logs.Error("Local connection server failed ", err.Error())
		return
	}
	// Only needed to fetch the provider's rendezvous address below; nothing
	// after this point uses it, so every return from here on must close it.
	defer remoteConn.Close()
	if _, err := remoteConn.Write([]byte(crypt.Md5(l.Password))); err != nil {
		logs.Error("Local connection server failed ", err.Error())
		return
	}
	var rAddr []byte
	//读取服务端地址、密钥 继续做处理
	if rAddr, err = remoteConn.GetShortLenContent(); err != nil {
		logs.Error(err)
		return
	}
	var localConn net.PacketConn
	var remoteAddress string
	if remoteAddress, localConn, err = handleP2PUdp(localAddr, string(rAddr), crypt.Md5(l.Password), common.WORK_P2P_VISITOR); err != nil {
		logs.Error(err)
		return
	}
	udpTunnel, err := kcp.NewConn(remoteAddress, nil, 150, 3, localConn)
	if err != nil || udpTunnel == nil {
		logs.Warn(err)
		localConn.Close()
		return
	}
	logs.Trace("successful create a connection with server", remoteAddress)
	conn.SetUdpSession(udpTunnel)
	publishP2PSession(gen, udpTunnel, nps_mux.NewMux(udpTunnel, "kcp", config.DisconnectTime))
}

// publishP2PSession makes a freshly built p2p session the current one, unless
// CloseLocalServer has moved the connection on to a new cycle since gen was
// read (newUdpConn's dial and handshake have no deadline, so that can take
// a while): the server has forgotten the pairing a stale session was built
// for, so publishing it would resurrect it behind whatever the new cycle has
// since set up instead.
func publishP2PSession(gen int64, udpTunnel net.Conn, m *nps_mux.Mux) {
	lock.Lock()
	if p2pGeneration != gen {
		lock.Unlock()
		// m.Close() already closes udpTunnel, the conn it was built on.
		m.Close()
		return
	}
	// A config with more than one non-"secret" LocalServer starts one
	// handleUdpMonitor per entry, all sharing this same session: if two
	// rebuild within the same generation, the second one here must not just
	// overwrite the first and leak its mux goroutines and socket. muxSession
	// and udpConn are only ever set together, here and in CloseLocalServer,
	// so closing the old mux (which closes its conn in turn) is enough.
	oldMux := muxSession
	udpConn = udpTunnel
	muxSession = m
	p2pNetBridge = &p2pBridge{}
	lock.Unlock()
	if oldMux != nil {
		oldMux.Close()
	}
}
