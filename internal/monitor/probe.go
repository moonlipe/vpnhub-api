package monitor

import (
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// probeScript roda dentro do container da VPN (sh -c script probe <alvo>) e
// imprime seções marcadas por "@@". Só lê estado: contadores, interfaces,
// rotas, dados públicos do WireGuard (nunca a chave privada) e um ping.
const probeScript = `
echo @@dev; cat /proc/net/dev
echo @@link; ip -o link show
echo @@addr; ip -o -4 addr show
echo @@route; ip -o -4 route show
if command -v wg >/dev/null 2>&1 && [ -n "$(wg show interfaces 2>/dev/null)" ]; then
  echo @@wgpub; wg show all public-key 2>/dev/null
  echo @@wgep; wg show all endpoints 2>/dev/null
  echo @@wghs; wg show all latest-handshakes 2>/dev/null
  echo @@wgka; wg show all persistent-keepalive 2>/dev/null
  echo @@wgips; wg show all allowed-ips 2>/dev/null
fi
echo @@env
echo "gw=${VPN_GATEWAY:-}"
echo "hc=${SNX_HEALTHCHECK_IP:-}"
echo @@snx; grep -E '^[[:space:]]*server[-_]name[[:space:]]*=' /etc/vpn-hub/snx/config.toml 2>/dev/null | head -n 1
T="$1"; [ -z "$T" ] && T="${SNX_HEALTHCHECK_IP:-}"
echo @@ping
if [ -n "$T" ]; then echo "target=$T"; ping -n -c 3 -i 0.2 -W 2 -q "$T" 2>&1; fi
echo @@end
`

var tunnelIfaceRe = regexp.MustCompile(`^(ppp|wg|snx|tun|tap|xfrm|ipsec|vti)`)

type Iface struct {
	Name    string   `json:"name"`
	Up      bool     `json:"up"`
	MTU     int      `json:"mtu"`
	Addrs   []string `json:"addrs"`
	RxBytes uint64   `json:"rx_bytes"`
	TxBytes uint64   `json:"tx_bytes"`
}

type WGPeer struct {
	Iface      string     `json:"iface"`
	PublicKey  string     `json:"public_key"`
	Endpoint   string     `json:"endpoint"`
	AllowedIPs []string   `json:"allowed_ips"`
	Handshake  *time.Time `json:"handshake"`
	Keepalive  int        `json:"keepalive"`
}

// TunnelInfo é o resultado de um probe. Endpoint, gateway e chaves são
// sensíveis: a API só os entrega com a permissão "revelar".
type TunnelInfo struct {
	Tunnels       []Iface           `json:"tunnels"` // só interfaces de túnel
	Routes        []string          `json:"routes"`  // destinos roteados pelos túneis
	Peers         []WGPeer          `json:"peers"`
	WGPublicKeys  map[string]string `json:"wg_public_keys"`
	Gateway       string            `json:"gateway"` // forti: VPN_GATEWAY; snx: server_name
	LatencyTarget string            `json:"latency_target"`
	LatencyMs     *float64          `json:"latency_ms"`
	LossPct       *float64          `json:"loss_pct"`
}

func (t *TunnelInfo) Up() bool {
	for _, i := range t.Tunnels {
		if i.Up {
			return true
		}
	}
	return false
}

func (t *TunnelInfo) Counters() (rx, tx uint64) {
	for _, i := range t.Tunnels {
		rx += i.RxBytes
		tx += i.TxBytes
	}
	return
}

// LastHandshake é o handshake WireGuard mais recente entre os peers (nil se nenhum).
func (t *TunnelInfo) LastHandshake() *time.Time {
	var best *time.Time
	for _, p := range t.Peers {
		if p.Handshake != nil && (best == nil || p.Handshake.After(*best)) {
			best = p.Handshake
		}
	}
	return best
}

var (
	pingLossRe = regexp.MustCompile(`([\d.]+)% packet loss`)
	pingRttRe  = regexp.MustCompile(`= [\d.]+/([\d.]+)/`)
	linkRe     = regexp.MustCompile(`^\d+:\s+([^:@\s]+)(?:@\S+)?:\s+<([^>]*)>.*?\bmtu\s+(\d+)`)
)

func parseProbe(out string) *TunnelInfo {
	sections := map[string][]string{}
	cur := ""
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.HasPrefix(line, "@@") {
			cur = strings.TrimPrefix(line, "@@")
			continue
		}
		if cur != "" && strings.TrimSpace(line) != "" {
			sections[cur] = append(sections[cur], line)
		}
	}

	ifaces := map[string]*Iface{}
	get := func(name string) *Iface {
		if i, ok := ifaces[name]; ok {
			return i
		}
		i := &Iface{Name: name, Addrs: []string{}}
		ifaces[name] = i
		return i
	}

	for _, l := range sections["dev"] {
		name, rest, ok := strings.Cut(l, ":")
		if !ok {
			continue
		}
		name = strings.TrimSpace(name)
		f := strings.Fields(rest)
		if len(f) < 9 || !tunnelIfaceRe.MatchString(name) {
			continue
		}
		i := get(name)
		i.RxBytes, _ = strconv.ParseUint(f[0], 10, 64)
		i.TxBytes, _ = strconv.ParseUint(f[8], 10, 64)
	}
	for _, l := range sections["link"] {
		m := linkRe.FindStringSubmatch(l)
		if m == nil || !tunnelIfaceRe.MatchString(m[1]) {
			continue
		}
		i := get(m[1])
		i.Up = strings.Contains(","+m[2]+",", ",UP,")
		i.MTU, _ = strconv.Atoi(m[3])
	}
	for _, l := range sections["addr"] {
		f := strings.Fields(l)
		if len(f) < 4 || !tunnelIfaceRe.MatchString(f[1]) {
			continue
		}
		for k := 2; k+1 < len(f); k++ {
			if f[k] == "inet" {
				get(f[1]).Addrs = append(get(f[1]).Addrs, f[k+1])
			}
		}
	}

	info := &TunnelInfo{Routes: []string{}, Peers: []WGPeer{}, WGPublicKeys: map[string]string{}}
	seen := map[string]bool{}
	for _, l := range sections["route"] {
		f := strings.Fields(l)
		for k := 0; k+1 < len(f); k++ {
			if f[k] == "dev" && tunnelIfaceRe.MatchString(f[k+1]) {
				dst := f[0]
				if dst == "default" {
					dst = "0.0.0.0/0"
				}
				if !seen[dst] {
					seen[dst] = true
					info.Routes = append(info.Routes, dst)
				}
			}
		}
	}

	// WireGuard: "iface\tpeer\tvalor" (public-key: "iface\tchave")
	peers := map[string]*WGPeer{}
	peer := func(iface, key string) *WGPeer {
		k := iface + "/" + key
		if p, ok := peers[k]; ok {
			return p
		}
		p := &WGPeer{Iface: iface, PublicKey: key, AllowedIPs: []string{}}
		peers[k] = p
		return p
	}
	for _, l := range sections["wgpub"] {
		if f := strings.Fields(l); len(f) == 2 {
			info.WGPublicKeys[f[0]] = f[1]
		}
	}
	for _, l := range sections["wgep"] {
		if f := strings.Fields(l); len(f) == 3 {
			ep := f[2]
			if ep == "(none)" {
				ep = ""
			}
			peer(f[0], f[1]).Endpoint = ep
		}
	}
	for _, l := range sections["wghs"] {
		if f := strings.Fields(l); len(f) == 3 {
			if ts, err := strconv.ParseInt(f[2], 10, 64); err == nil && ts > 0 {
				t := time.Unix(ts, 0)
				peer(f[0], f[1]).Handshake = &t
			} else {
				peer(f[0], f[1])
			}
		}
	}
	for _, l := range sections["wgka"] {
		if f := strings.Fields(l); len(f) == 3 {
			n, _ := strconv.Atoi(f[2]) // "off" → 0
			peer(f[0], f[1]).Keepalive = n
		}
	}
	for _, l := range sections["wgips"] {
		if f := strings.Fields(l); len(f) >= 3 {
			p := peer(f[0], f[1])
			for _, ip := range f[2:] {
				if ip != "(none)" {
					p.AllowedIPs = append(p.AllowedIPs, strings.TrimSuffix(ip, ","))
				}
			}
		}
	}
	for _, p := range peers {
		info.Peers = append(info.Peers, *p)
	}
	sort.Slice(info.Peers, func(a, b int) bool {
		return info.Peers[a].Iface+info.Peers[a].PublicKey < info.Peers[b].Iface+info.Peers[b].PublicKey
	})

	for _, l := range sections["env"] {
		if v, ok := strings.CutPrefix(l, "gw="); ok && v != "" {
			info.Gateway = v
		}
	}
	for _, l := range sections["snx"] {
		if _, v, ok := strings.Cut(l, "="); ok && info.Gateway == "" {
			info.Gateway = strings.Trim(strings.TrimSpace(v), `"'`)
		}
	}

	for _, l := range sections["ping"] {
		if v, ok := strings.CutPrefix(l, "target="); ok {
			info.LatencyTarget = v
		}
		if m := pingLossRe.FindStringSubmatch(l); m != nil {
			if v, err := strconv.ParseFloat(m[1], 64); err == nil {
				info.LossPct = &v
			}
		}
		if m := pingRttRe.FindStringSubmatch(l); m != nil {
			if v, err := strconv.ParseFloat(m[1], 64); err == nil {
				info.LatencyMs = &v
			}
		}
	}

	names := make([]string, 0, len(ifaces))
	for n := range ifaces {
		names = append(names, n)
	}
	sort.Strings(names)
	info.Tunnels = []Iface{}
	for _, n := range names {
		info.Tunnels = append(info.Tunnels, *ifaces[n])
	}
	return info
}
