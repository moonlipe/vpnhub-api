// Package tunnels descreve, valida e materializa (container + Podman secrets)
// os túneis de VPN gerenciados pelo painel.
//
// A Spec guarda só dados não sensíveis (vai para o banco e para o front).
// Senhas e chaves ficam em Secrets, gravadas como Podman secrets e nunca
// devolvidas pela API.
package tunnels

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"golang.org/x/crypto/curve25519"
)

const (
	TypeForti     = "forti"
	TypeSNX       = "snx"
	TypeWireGuard = "wireguard"
)

type Forward struct {
	Alias      string `json:"alias,omitempty"`
	HostPort   int    `json:"host_port"`
	RemoteHost string `json:"remote_host"`
	RemotePort int    `json:"remote_port"`
	// NoPublish: o socat só escuta dentro do container (acesso pelo IP da VPN,
	// ex.: WireGuard de administração); a porta não é publicada no host.
	NoPublish bool `json:"no_publish,omitempty"`
}

type Forti struct {
	Gateway     string `json:"gateway"`
	Username    string `json:"username"`
	Auth        string `json:"auth"` // saml | password
	TrustedCert string `json:"trusted_cert"`
	Realm       string `json:"realm"`
	SetDNS      bool   `json:"set_dns"`
	ExtraArgs   string `json:"extra_args"`
}

type WGPeer struct {
	PublicKey  string `json:"public_key"`
	Endpoint   string `json:"endpoint"`
	AllowedIPs string `json:"allowed_ips"`
	Keepalive  int    `json:"keepalive"`
	HasPSK     bool   `json:"has_psk"` // a PSK em si fica nos secrets
}

type WireGuard struct {
	Address    string   `json:"address"`
	DNS        string   `json:"dns"`
	MTU        int      `json:"mtu"`
	ListenPort int      `json:"listen_port"`
	PublicKey  string   `json:"public_key"` // derivada da privada (informativa)
	Peers      []WGPeer `json:"peers"`
}

type SNX struct {
	ServerName string   `json:"server_name"`
	LoginType  string   `json:"login_type"` // login-type do gateway (ex.: vpn_Username_Password); snx-rs -m info lista
	Username   string   `json:"username"`
	Routes     []string `json:"routes"` // add-routes; vazio = rotas enviadas pelo gateway
	// LegacyAuth lê specs antigas ("auth_type": "password") e é convertido em LoginType.
	LegacyAuth    string `json:"auth_type,omitempty"`
	HealthcheckIP string `json:"healthcheck_ip"`
	Extra         string `json:"extra"` // linhas TOML adicionais, sem segredos
}

// Spec é a descrição não sensível de um túnel.
type Spec struct {
	Type        string    `json:"type"`
	Forwards    []Forward `json:"forwards"`
	DNSServers  string    `json:"dns_servers"` // VPN_DNS_SERVERS (vazio = padrão da imagem)
	Debug       bool      `json:"debug"`
	StateVolume string    `json:"state_volume,omitempty"` // forti: sessão do Azure AD

	Forti     *Forti     `json:"forti,omitempty"`
	WireGuard *WireGuard `json:"wireguard,omitempty"`
	SNX       *SNX       `json:"snx,omitempty"`
}

// Secrets são os valores sensíveis do túnel (nunca saem do servidor).
type Secrets struct {
	Password   string            `json:"password,omitempty"`    // forti / snx
	PrivateKey string            `json:"private_key,omitempty"` // wireguard
	PSK        map[string]string `json:"psk,omitempty"`         // wireguard: chave pública do peer → PSK
}

var (
	nameRe   = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{1,62}$`)
	hostRe   = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9.-]{0,251}[a-zA-Z0-9])?$`)
	certRe   = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)
	safeArgs = regexp.MustCompile(`^[a-zA-Z0-9 ._=:/@,+-]*$`)
	userRe   = regexp.MustCompile(`^[^\s"'\\]{1,128}$`)
)

func ValidName(n string) bool { return nameRe.MatchString(n) }

func validHost(h string) bool { return net.ParseIP(h) != nil || hostRe.MatchString(h) }

func validHostPort(hp string) bool {
	h, p, err := net.SplitHostPort(hp)
	if err != nil {
		return validHost(hp)
	}
	n, err := strconv.Atoi(p)
	return err == nil && n > 0 && n < 65536 && validHost(strings.Trim(h, "[]"))
}

func validCIDRList(s string) bool {
	for _, c := range splitList(s) {
		if _, _, err := net.ParseCIDR(c); err != nil {
			if net.ParseIP(c) == nil {
				return false
			}
		}
	}
	return true
}

func splitList(s string) []string {
	var out []string
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\t' }) {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}

// ValidKey confere uma chave WireGuard (32 bytes em base64).
func ValidKey(k string) bool {
	b, err := base64.StdEncoding.DecodeString(k)
	return err == nil && len(b) == 32
}

// GenerateKey gera uma chave privada WireGuard.
func GenerateKey() (string, error) {
	var k [32]byte
	if _, err := rand.Read(k[:]); err != nil {
		return "", err
	}
	k[0] &= 248
	k[31] = (k[31] & 127) | 64
	return base64.StdEncoding.EncodeToString(k[:]), nil
}

// PublicKey deriva a chave pública de uma chave privada WireGuard.
func PublicKey(priv string) (string, error) {
	b, err := base64.StdEncoding.DecodeString(priv)
	if err != nil || len(b) != 32 {
		return "", fmt.Errorf("chave privada inválida")
	}
	pub, err := curve25519.X25519(b, curve25519.Basepoint)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(pub), nil
}

// Normalize limpa espaços e completa padrões.
func (s *Spec) Normalize() {
	s.DNSServers = strings.TrimSpace(s.DNSServers)
	if s.Forwards == nil {
		s.Forwards = []Forward{}
	}
	for i := range s.Forwards {
		s.Forwards[i].Alias = strings.TrimSpace(s.Forwards[i].Alias)
		s.Forwards[i].RemoteHost = strings.TrimSpace(s.Forwards[i].RemoteHost)
	}
	if f := s.Forti; f != nil {
		f.Gateway = strings.TrimPrefix(strings.TrimSpace(f.Gateway), "https://")
		f.Username, f.TrustedCert = strings.TrimSpace(f.Username), strings.TrimSpace(f.TrustedCert)
		f.Realm, f.ExtraArgs = strings.TrimSpace(f.Realm), strings.TrimSpace(f.ExtraArgs)
		if f.Auth == "" {
			f.Auth = "saml"
		}
	}
	if w := s.WireGuard; w != nil {
		w.Address, w.DNS = strings.Join(splitList(w.Address), ", "), strings.Join(splitList(w.DNS), ", ")
		for i := range w.Peers {
			p := &w.Peers[i]
			p.PublicKey, p.Endpoint = strings.TrimSpace(p.PublicKey), strings.TrimSpace(p.Endpoint)
			p.AllowedIPs = strings.Join(splitList(p.AllowedIPs), ", ")
		}
	}
	if n := s.SNX; n != nil {
		n.ServerName, n.Username = strings.TrimSpace(n.ServerName), strings.TrimSpace(n.Username)
		n.HealthcheckIP, n.Extra = strings.TrimSpace(n.HealthcheckIP), strings.TrimSpace(n.Extra)
		var r []string
		for _, x := range n.Routes {
			r = append(r, splitList(x)...)
		}
		n.Routes = r
		n.LoginType = strings.TrimSpace(n.LoginType)
		if n.LoginType == "" && n.LegacyAuth == "password" {
			n.LoginType = "vpn_Username_Password"
		}
		n.LegacyAuth = ""
	}
}

// Validate confere a Spec e os segredos já completos (após mesclar os atuais).
func (s *Spec) Validate(sec Secrets) error {
	engines := 0
	for _, x := range []bool{s.Forti != nil, s.WireGuard != nil, s.SNX != nil} {
		if x {
			engines++
		}
	}
	if engines != 1 {
		return fmt.Errorf("informe exatamente uma engine")
	}
	seen := map[int]bool{}
	for _, f := range s.Forwards {
		if utf8.RuneCountInString(f.Alias) > 64 {
			return fmt.Errorf("port-forward: apelido deve ter no máximo 64 caracteres")
		}
		if f.HostPort < 1 || f.HostPort > 65535 || f.RemotePort < 1 || f.RemotePort > 65535 {
			return fmt.Errorf("port-forward: portas devem ficar entre 1 e 65535")
		}
		if seen[f.HostPort] {
			return fmt.Errorf("port-forward: porta %d repetida", f.HostPort)
		}
		seen[f.HostPort] = true
		if !validHost(f.RemoteHost) {
			return fmt.Errorf("port-forward: destino inválido %q", f.RemoteHost)
		}
	}
	if s.DNSServers != "" && s.DNSServers != "keep" {
		for _, d := range splitList(s.DNSServers) {
			if net.ParseIP(d) == nil {
				return fmt.Errorf("DNS inválido: %q", d)
			}
		}
	}
	switch {
	case s.Forti != nil:
		s.Type = TypeForti
		f := s.Forti
		if !validHostPort(f.Gateway) {
			return fmt.Errorf("gateway inválido (use host ou host:porta)")
		}
		if !userRe.MatchString(f.Username) {
			return fmt.Errorf("usuário inválido")
		}
		if sec.Password == "" {
			return fmt.Errorf("informe a senha")
		}
		if f.Auth != "saml" && f.Auth != "password" {
			return fmt.Errorf("autenticação deve ser saml ou password")
		}
		if f.TrustedCert != "" && !certRe.MatchString(f.TrustedCert) {
			return fmt.Errorf("certificado confiável deve ser o sha256 (64 hex)")
		}
		if !safeArgs.MatchString(f.ExtraArgs) || !safeArgs.MatchString(f.Realm) {
			return fmt.Errorf("realm/flags extras com caracteres não permitidos")
		}
	case s.WireGuard != nil:
		s.Type = TypeWireGuard
		w := s.WireGuard
		if !ValidKey(sec.PrivateKey) {
			return fmt.Errorf("chave privada inválida")
		}
		if w.Address == "" || !validCIDRList(w.Address) {
			return fmt.Errorf("endereço da interface inválido (ex.: 10.99.0.2/32)")
		}
		if w.DNS != "" && !validCIDRList(w.DNS) {
			return fmt.Errorf("DNS do WireGuard inválido")
		}
		if w.MTU != 0 && (w.MTU < 576 || w.MTU > 9000) {
			return fmt.Errorf("MTU deve ficar entre 576 e 9000")
		}
		if w.ListenPort < 0 || w.ListenPort > 65535 {
			return fmt.Errorf("porta de escuta inválida")
		}
		if len(w.Peers) == 0 {
			return fmt.Errorf("adicione ao menos um peer")
		}
		pk := map[string]bool{}
		for i, p := range w.Peers {
			if !ValidKey(p.PublicKey) {
				return fmt.Errorf("peer %d: chave pública inválida", i+1)
			}
			if pk[p.PublicKey] {
				return fmt.Errorf("peer %d: chave pública repetida", i+1)
			}
			pk[p.PublicKey] = true
			if p.Endpoint != "" && !validHostPort(p.Endpoint) {
				return fmt.Errorf("peer %d: endpoint inválido (host:porta)", i+1)
			}
			if p.AllowedIPs == "" || !validCIDRList(p.AllowedIPs) {
				return fmt.Errorf("peer %d: AllowedIPs inválido", i+1)
			}
			for _, c := range splitList(p.AllowedIPs) {
				if c == "0.0.0.0/0" || c == "::/0" {
					return fmt.Errorf("peer %d: não use rota default em AllowedIPs (roteia todo o tráfego do container)", i+1)
				}
			}
			if p.Keepalive < 0 || p.Keepalive > 3600 {
				return fmt.Errorf("peer %d: keepalive inválido", i+1)
			}
			if p.HasPSK && !ValidKey(sec.PSK[p.PublicKey]) {
				return fmt.Errorf("peer %d: chave pré-compartilhada inválida", i+1)
			}
		}
		pub, _ := PublicKey(sec.PrivateKey)
		w.PublicKey = pub
	case s.SNX != nil:
		s.Type = TypeSNX
		n := s.SNX
		if !validHost(n.ServerName) {
			return fmt.Errorf("servidor inválido")
		}
		if !regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`).MatchString(n.LoginType) {
			return fmt.Errorf("informe o tipo de login do gateway (ex.: vpn_Username_Password)")
		}
		if n.Username != "" && !userRe.MatchString(n.Username) {
			return fmt.Errorf("usuário inválido")
		}
		if sec.Password != "" && n.Username == "" {
			return fmt.Errorf("informe o usuário junto com a senha")
		}
		// Rotas são opcionais: sem elas, o snx-rs usa as que o gateway envia
		// (default-route = false impede a troca da rota default).
		for _, r := range n.Routes {
			_, ipn, err := net.ParseCIDR(r)
			if err != nil {
				return fmt.Errorf("rota inválida: %q", r)
			}
			if ones, _ := ipn.Mask.Size(); ones == 0 {
				return fmt.Errorf("rota %q desviaria todo o tráfego do container", r)
			}
		}
		if n.HealthcheckIP != "" && net.ParseIP(n.HealthcheckIP) == nil {
			return fmt.Errorf("IP do healthcheck inválido")
		}
		for _, line := range strings.Split(n.Extra, "\n") {
			k := strings.TrimSpace(strings.SplitN(line, "=", 2)[0])
			switch k {
			case "server-name", "login-type", "user-name", "password", "add-routes", "if-name", "default-route":
				return fmt.Errorf("a opção %q já é definida pelo formulário; remova das linhas extras", k)
			}
		}
	}
	return nil
}

func tomlString(s string) string {
	return strconv.Quote(s) // aspas e escapes compatíveis com TOML básico
}

// RenderWireGuard gera o wg0.conf.
func (s *Spec) RenderWireGuard(sec Secrets) []byte {
	w := s.WireGuard
	var b strings.Builder
	b.WriteString("# Gerado pelo painel vpnhub — edite pelo painel.\n[Interface]\n")
	fmt.Fprintf(&b, "PrivateKey = %s\nAddress = %s\n", sec.PrivateKey, w.Address)
	if w.DNS != "" {
		fmt.Fprintf(&b, "DNS = %s\n", w.DNS)
	}
	if w.MTU > 0 {
		fmt.Fprintf(&b, "MTU = %d\n", w.MTU)
	}
	if w.ListenPort > 0 {
		fmt.Fprintf(&b, "ListenPort = %d\n", w.ListenPort)
	}
	for _, p := range w.Peers {
		fmt.Fprintf(&b, "\n[Peer]\nPublicKey = %s\n", p.PublicKey)
		if p.HasPSK {
			fmt.Fprintf(&b, "PresharedKey = %s\n", sec.PSK[p.PublicKey])
		}
		if p.Endpoint != "" {
			fmt.Fprintf(&b, "Endpoint = %s\n", p.Endpoint)
		}
		fmt.Fprintf(&b, "AllowedIPs = %s\n", p.AllowedIPs)
		if p.Keepalive > 0 {
			fmt.Fprintf(&b, "PersistentKeepalive = %d\n", p.Keepalive)
		}
	}
	return []byte(b.String())
}

// RenderSNX gera o config.toml do snx-rs.
func (s *Spec) RenderSNX(sec Secrets) []byte {
	n := s.SNX
	var b strings.Builder
	b.WriteString("# Gerado pelo painel vpnhub — edite pelo painel.\n")
	fmt.Fprintf(&b, "server-name = %s\nlogin-type = %s\n", tomlString(n.ServerName), tomlString(n.LoginType))
	if n.Username != "" {
		fmt.Fprintf(&b, "user-name = %s\n", tomlString(n.Username))
	}
	if sec.Password != "" {
		// O snx-rs exige a senha em base64; o painel guarda o texto puro.
		fmt.Fprintf(&b, "password = %s\n", tomlString(base64.StdEncoding.EncodeToString([]byte(sec.Password))))
	}
	b.WriteString("if-name = \"snx0\"\ndefault-route = false\n")
	if len(n.Routes) > 0 {
		fmt.Fprintf(&b, "add-routes = %s\n", tomlString(strings.Join(n.Routes, ",")))
	}
	if n.Extra != "" {
		b.WriteString(n.Extra + "\n")
	}
	return []byte(b.String())
}

// SocatForwards monta SOCAT_FORWARDS ("porta:ip:porta,...").
func (s *Spec) SocatForwards() string {
	parts := make([]string, len(s.Forwards))
	for i, f := range s.Forwards {
		parts[i] = fmt.Sprintf("%d:%s:%d", f.HostPort, f.RemoteHost, f.RemotePort)
	}
	return strings.Join(parts, ",")
}

// Routes devolve as sub-redes que o túnel deve rotear (para exibição).
func (s *Spec) Routes() []string {
	switch {
	case s.WireGuard != nil:
		var r []string
		for _, p := range s.WireGuard.Peers {
			r = append(r, splitList(p.AllowedIPs)...)
		}
		return r
	case s.SNX != nil:
		return s.SNX.Routes
	}
	return nil
}
