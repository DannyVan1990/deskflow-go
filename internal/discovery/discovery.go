package discovery

import (
	"encoding/json"
	"fmt"
	"net"
	"runtime"
	"sync"
	"time"
)

const DiscoveryPort = 24801

type Peer struct {
	Name        string `json:"name"`
	OS          string `json:"os"`
	IP          string `json:"ip"`
	Port        int    `json:"port"`
	Fingerprint string `json:"fingerprint"`
	LastSeen    int64  `json:"lastSeen"`
}

type beaconPacket struct {
	Magic       string `json:"magic"`
	Name        string `json:"name"`
	OS          string `json:"os"`
	Port        int    `json:"port"`
	Fingerprint string `json:"fingerprint"`
}

type Service struct {
	mu      sync.Mutex
	peers   map[string]Peer
	stopCh  chan struct{}
	bStopCh chan struct{}
	running bool
	bcast   bool
	myFP    string
}

func NewService(myFingerprint string) *Service {
	return &Service{
		peers: make(map[string]Peer),
		myFP:  myFingerprint,
	}
}

func (s *Service) SetMyFingerprint(fp string) {
	s.mu.Lock()
	s.myFP = fp
	s.mu.Unlock()
}

func (s *Service) StartListener() {
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return
	}
	s.running = true
	s.stopCh = make(chan struct{})
	stopCh := s.stopCh
	s.mu.Unlock()

	go s.listenLoop(stopCh)
	go s.pruneLoop(stopCh)
}

func (s *Service) StopListener() {
	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		return
	}
	s.running = false
	close(s.stopCh)
	s.mu.Unlock()
}

func (s *Service) StartBroadcast(name string, port int, fp string) {
	s.StopBroadcast()
	s.mu.Lock()
	s.bcast = true
	s.bStopCh = make(chan struct{})
	stopCh := s.bStopCh
	s.mu.Unlock()

	go func() {
		pkt := beaconPacket{
			Magic:       "DFG_DISCOVER_V1",
			Name:        name,
			OS:          runtime.GOOS,
			Port:        port,
			Fingerprint: fp,
		}
		raw, _ := json.Marshal(pkt)
		ticker := time.NewTicker(1500 * time.Millisecond)
		defer ticker.Stop()
		sendAllSubnets(raw)
		for {
			select {
			case <-stopCh:
				return
			case <-ticker.C:
				sendAllSubnets(raw)
			}
		}
	}()
}

func (s *Service) StopBroadcast() {
	s.mu.Lock()
	if s.bcast && s.bStopCh != nil {
		close(s.bStopCh)
		s.bStopCh = nil
		s.bcast = false
	}
	s.mu.Unlock()
}

func (s *Service) Peers() []Peer {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().Unix()
	out := make([]Peer, 0, len(s.peers))
	for _, p := range s.peers {
		if now-p.LastSeen <= 6 {
			out = append(out, p)
		}
	}
	return out
}

func (s *Service) listenLoop(stopCh chan struct{}) {
	addr := &net.UDPAddr{IP: net.IPv4zero, Port: DiscoveryPort}
	conn, err := net.ListenUDP("udp4", addr)
	if err != nil {
		return
	}
	defer conn.Close()

	go func() {
		<-stopCh
		_ = conn.Close()
	}()

	buf := make([]byte, 2048)
	for {
		n, raddr, err := conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		var pkt beaconPacket
		if err := json.Unmarshal(buf[:n], &pkt); err != nil || pkt.Magic != "DFG_DISCOVER_V1" {
			continue
		}
		if raddr.IP.IsLinkLocalUnicast() {
			continue
		}
		s.mu.Lock()
		if pkt.Fingerprint != "" && pkt.Fingerprint == s.myFP {
			s.mu.Unlock()
			continue
		}
		ip := raddr.IP.String()
		key := fmt.Sprintf("%s:%d", ip, pkt.Port)
		s.peers[key] = Peer{
			Name:        pkt.Name,
			OS:          pkt.OS,
			IP:          ip,
			Port:        pkt.Port,
			Fingerprint: pkt.Fingerprint,
			LastSeen:    time.Now().Unix(),
		}
		s.mu.Unlock()
	}
}

func (s *Service) pruneLoop(stopCh chan struct{}) {
	ticker := time.NewTicker(3 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-stopCh:
			return
		case <-ticker.C:
			now := time.Now().Unix()
			s.mu.Lock()
			for k, p := range s.peers {
				if now-p.LastSeen > 8 {
					delete(s.peers, k)
				}
			}
			s.mu.Unlock()
		}
	}
}

// sendAllSubnets broadcasts to every active non-link-local IPv4 subnet broadcast + global 255.255.255.255
func sendAllSubnets(payload []byte) {
	seen := make(map[string]bool)
	sendTo := func(ip net.IP) {
		k := ip.String()
		if seen[k] {
			return
		}
		seen[k] = true
		dst := &net.UDPAddr{IP: ip, Port: DiscoveryPort}
		conn, err := net.DialUDP("udp4", nil, dst)
		if err != nil {
			return
		}
		_, _ = conn.Write(payload)
		_ = conn.Close()
	}

	ifaces, err := net.Interfaces()
	if err == nil {
		for _, iface := range ifaces {
			if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 || iface.Flags&net.FlagBroadcast == 0 {
				continue
			}
			addrs, err := iface.Addrs()
			if err != nil {
				continue
			}
			for _, addr := range addrs {
				ipNet, ok := addr.(*net.IPNet)
				if !ok {
					continue
				}
				v4 := ipNet.IP.To4()
				if v4 == nil || v4.IsLoopback() || v4.IsLinkLocalUnicast() || len(ipNet.Mask) != 4 {
					continue
				}
				bcast := make(net.IP, 4)
				for i := 0; i < 4; i++ {
					bcast[i] = v4[i] | ^ipNet.Mask[i]
				}
				sendTo(bcast)
			}
		}
	}
	sendTo(net.IPv4bcast)
}
