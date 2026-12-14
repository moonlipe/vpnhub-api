package tunnels

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/moonlipe/vpnhub-api/internal/podman"
)

const (
	stateDir    = "/opt/vpn-daemon/.local"
	wgConfPath  = "/etc/vpn-hub/wireguard/wg0.conf"
	snxConfPath = "/etc/vpn-hub/snx/config.toml"

	LabelManaged = "vpnhub.managed"
)

// Manager cria, recria e remove os containers dos túneis gerenciados.
type Manager struct {
	pm    *podman.Client
	Image string // imagem padrão das VPNs
	// BindIP é o IP do host onde os port-forwards são publicados ("" = todas as interfaces).
	BindIP string
}

func NewManager(pm *podman.Client, image string) *Manager {
	return &Manager{pm: pm, Image: image}
}

func secretName(container, kind string) string { return "vpnhub." + container + "." + kind }

// StoreSecret guarda o JSON com todos os segredos do túnel (nunca montado em container).
func storeSecret(c string) string { return secretName(c, "store") }

// LoadSecrets lê os segredos atuais de um túnel gerenciado.
func (m *Manager) LoadSecrets(ctx context.Context, container string) (Secrets, error) {
	var s Secrets
	raw, err := m.pm.SecretValue(ctx, storeSecret(container))
	if errors.Is(err, podman.ErrNotFound) {
		return s, nil
	}
	if err != nil {
		return s, err
	}
	err = json.Unmarshal(raw, &s)
	return s, err
}

func (m *Manager) removeSecrets(ctx context.Context, container string, keepStore bool) error {
	names, err := m.pm.ListSecrets(ctx)
	if err != nil {
		return err
	}
	prefix := "vpnhub." + container + "."
	for _, n := range names {
		if !strings.HasPrefix(n, prefix) || strings.Contains(n[len(prefix):], ".") {
			continue
		}
		if keepStore && n == storeSecret(container) {
			continue
		}
		if err := m.pm.RemoveSecret(ctx, n); err != nil {
			return err
		}
	}
	return nil
}

// SaveSecrets grava (substituindo) o secret com os valores sensíveis do túnel.
// Ele não é montado em container, então pode ser trocado a qualquer momento.
func (m *Manager) SaveSecrets(ctx context.Context, container string, sec Secrets) error {
	data, _ := json.Marshal(sec)
	if err := m.pm.RemoveSecret(ctx, storeSecret(container)); err != nil {
		return err
	}
	return m.pm.CreateSecret(ctx, storeSecret(container), data, map[string]string{"vpnhub.container": container})
}

// NetDependents lista os containers que usam a rede de container
// (network_mode: "container:<container>"), como o próprio painel quando ele
// entra na rede da WireGuard de administração. Recriar ou remover o container
// derrubaria a rede deles, e o Podman recusa a remoção.
func (m *Manager) NetDependents(ctx context.Context, container string) ([]string, error) {
	target, err := m.pm.Inspect(ctx, container)
	if errors.Is(err, podman.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	targetName := strings.TrimPrefix(target.Name, "/")
	list, err := m.pm.List(ctx)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, c := range list {
		if c.ID == target.ID {
			continue
		}
		ins, err := m.pm.Inspect(ctx, c.ID)
		if err != nil {
			continue // removido entre o List e o Inspect
		}
		ref, ok := strings.CutPrefix(ins.HostConfig.NetworkMode, "container:")
		if ok && (ref == target.ID || ref == targetName || (len(ref) >= 12 && strings.HasPrefix(target.ID, ref))) {
			out = append(out, c.Name())
		}
	}
	return out, nil
}

// Apply (re)cria o container do túnel a partir da Spec e dos segredos.
// É idempotente: remove o container e os secrets atuais antes de recriar.
// O volume de estado (sessão SAML do Forti) é preservado.
func (m *Manager) Apply(ctx context.Context, container string, spec *Spec, sec Secrets) error {
	if err := m.pm.EnsureImage(ctx, m.Image); err != nil {
		return fmt.Errorf("imagem %s: %w", m.Image, err)
	}
	// Os segredos são gravados antes de mexer no container: se algo falhar
	// adiante, dá para reaplicar sem perder senhas e chaves.
	if err := m.SaveSecrets(ctx, container, sec); err != nil {
		return fmt.Errorf("gravar secrets: %w", err)
	}
	if err := m.pm.Remove(ctx, container); err != nil {
		return fmt.Errorf("remover container atual: %w", err)
	}
	if err := m.removeSecrets(ctx, container, true); err != nil {
		return fmt.Errorf("remover secrets atuais: %w", err)
	}
	labels := map[string]string{"vpnhub.container": container}

	cs := podman.CreateSpec{
		Name:       container,
		Image:      m.Image,
		Labels:     map[string]string{"vpnhub.type": spec.Type, LabelManaged: "true"},
		Env:        map[string]string{},
		Privileged: true,
		// on-failure: o Podman religa se o processo cair, mas o podman-restart.service
		// não liga no boot; quem religa é o painel, pelo estado desejado (internal/bootstate).
		RestartPolicy: "on-failure",
		Devices:       []podman.Device{{Path: "/dev/net/tun"}},
		Sysctl:        map[string]string{"net.ipv4.ip_forward": "1"},
	}
	if fw := spec.SocatForwards(); fw != "" {
		cs.Env["SOCAT_FORWARDS"] = fw
		for _, f := range spec.Forwards {
			if f.NoPublish {
				continue
			}
			cs.PortMappings = append(cs.PortMappings, podman.PortMapping{
				HostIP: m.BindIP, HostPort: uint16(f.HostPort), ContainerPort: uint16(f.HostPort), Protocol: "tcp"})
		}
	}
	if spec.DNSServers != "" {
		cs.Env["VPN_DNS_SERVERS"] = spec.DNSServers
	}
	if spec.Debug {
		cs.Env["VPN_DEBUG"] = "1"
	}
	mount := func(kind, target string, data []byte) error {
		name := secretName(container, kind)
		if err := m.pm.CreateSecret(ctx, name, data, labels); err != nil {
			return fmt.Errorf("gravar secret %s: %w", kind, err)
		}
		cs.Secrets = append(cs.Secrets, podman.SecretMount{Source: name, Target: target, Mode: 0o400})
		return nil
	}

	switch spec.Type {
	case TypeForti:
		f := spec.Forti
		cs.Devices = append(cs.Devices, podman.Device{Path: "/dev/ppp"})
		cs.Env["VPN_GATEWAY"] = f.Gateway
		cs.Env["VPN_USERNAME"] = f.Username
		cs.Env["FORTI_AUTH"] = f.Auth
		if f.Auth == "password" {
			cs.Env["FORTI_SET_DNS"] = map[bool]string{true: "1", false: "0"}[f.SetDNS]
			if f.TrustedCert != "" {
				cs.Env["FORTI_TRUSTED_CERT"] = f.TrustedCert
			}
			if f.Realm != "" {
				cs.Env["FORTI_REALM"] = f.Realm
			}
			if f.ExtraArgs != "" {
				cs.Env["FORTI_EXTRA_ARGS"] = f.ExtraArgs
			}
		}
		pw := secretName(container, "password")
		if err := m.pm.CreateSecret(ctx, pw, []byte(sec.Password), labels); err != nil {
			return fmt.Errorf("gravar secret password: %w", err)
		}
		cs.SecretEnv = map[string]string{"VPN_PASSWORD": pw}
		if spec.StateVolume == "" {
			spec.StateVolume = container + "-state"
		}
		cs.Volumes = []podman.NamedVolume{{Name: spec.StateVolume, Dest: stateDir}}
	case TypeWireGuard:
		// Porta de escuta (lado servidor do túnel): publica em UDP no host.
		if lp := spec.WireGuard.ListenPort; lp > 0 {
			cs.PortMappings = append(cs.PortMappings, podman.PortMapping{
				HostIP: m.BindIP, HostPort: uint16(lp), ContainerPort: uint16(lp), Protocol: "udp"})
		}
		if err := mount("wgconf", wgConfPath, spec.RenderWireGuard(sec)); err != nil {
			return err
		}
	case TypeSNX:
		if spec.SNX.HealthcheckIP != "" {
			cs.Env["SNX_HEALTHCHECK_IP"] = spec.SNX.HealthcheckIP
		}
		if err := mount("snxconf", snxConfPath, spec.RenderSNX(sec)); err != nil {
			return err
		}
	default:
		return fmt.Errorf("engine desconhecida: %q", spec.Type)
	}

	if err := m.pm.Create(ctx, cs); err != nil {
		return fmt.Errorf("criar container: %w", err)
	}
	if err := m.pm.Start(ctx, container); err != nil {
		return fmt.Errorf("iniciar container: %w", err)
	}
	return nil
}

// Remove apaga container, secrets e, se pedido, o volume de estado.
func (m *Manager) Remove(ctx context.Context, container string, spec *Spec, removeState bool) error {
	if err := m.pm.Remove(ctx, container); err != nil {
		return err
	}
	if err := m.removeSecrets(ctx, container, false); err != nil {
		return err
	}
	if removeState && spec != nil && spec.StateVolume != "" {
		// O volume pode levar um instante para ser liberado após a remoção do container.
		var err error
		for range 5 {
			if err = m.pm.RemoveVolume(ctx, spec.StateVolume); err == nil {
				return nil
			}
			time.Sleep(time.Second)
		}
		return err
	}
	return nil
}

// ---------------------------------------------------------------- importação

// Import monta Spec + Secrets a partir de um container existente (criado pelo
// compose ou à mão) para que o painel passe a gerenciá-lo. Lê o ambiente pelo
// inspect e as configs de dentro do container (ele precisa estar rodando para
// WireGuard/SNX).
func (m *Manager) Import(ctx context.Context, container, typ string) (*Spec, Secrets, error) {
	var sec Secrets
	ins, err := m.pm.Inspect(ctx, container)
	if err != nil {
		return nil, sec, err
	}
	env := map[string]string{}
	for _, kv := range ins.Config.Env {
		if k, v, ok := strings.Cut(kv, "="); ok {
			env[k] = v
		}
	}
	spec := &Spec{Type: typ, DNSServers: env["VPN_DNS_SERVERS"], Debug: env["VPN_DEBUG"] == "1"}
	if spec.DNSServers == "8.8.8.8 8.8.4.4" {
		spec.DNSServers = ""
	}
	if fw := strings.TrimSpace(env["SOCAT_FORWARDS"]); fw != "" {
		for _, item := range strings.Split(fw, ",") {
			p := strings.Split(strings.TrimSpace(item), ":")
			if len(p) != 3 {
				return nil, sec, fmt.Errorf("SOCAT_FORWARDS com formato inesperado: %q", item)
			}
			hp, e1 := strconv.Atoi(p[0])
			rp, e2 := strconv.Atoi(p[2])
			if e1 != nil || e2 != nil {
				return nil, sec, fmt.Errorf("SOCAT_FORWARDS com porta inválida: %q", item)
			}
			// Porta que o container não publicava continua só dentro dele.
			_, published := ins.HostConfig.PortBindings[strconv.Itoa(hp)+"/tcp"]
			spec.Forwards = append(spec.Forwards, Forward{HostPort: hp, RemoteHost: p[1], RemotePort: rp, NoPublish: !published})
		}
	}
	readFile := func(path string) (string, error) {
		out, err := m.pm.ExecOutput(ctx, container, []string{"cat", path}, 256<<10)
		if err != nil {
			return "", fmt.Errorf("ler %s no container (ele precisa estar ligado): %w", path, err)
		}
		return string(out), nil
	}

	switch typ {
	case TypeForti:
		spec.Forti = &Forti{Gateway: env["VPN_GATEWAY"], Username: env["VPN_USERNAME"], Auth: env["FORTI_AUTH"],
			TrustedCert: env["FORTI_TRUSTED_CERT"], Realm: env["FORTI_REALM"], SetDNS: env["FORTI_SET_DNS"] != "0",
			ExtraArgs: env["FORTI_EXTRA_ARGS"]}
		sec.Password = env["VPN_PASSWORD"]
		for _, mnt := range ins.Mounts {
			if mnt.Destination == stateDir && mnt.Type == "volume" {
				spec.StateVolume = mnt.Name
			}
		}
	case TypeWireGuard:
		out, err := m.pm.ExecOutput(ctx, container, []string{"sh", "-c", "ls /etc/vpn-hub/wireguard/*.conf"}, 64<<10)
		if err != nil {
			return nil, sec, fmt.Errorf("listar configs do WireGuard (o container precisa estar ligado): %w", err)
		}
		files := strings.Fields(string(out))
		if len(files) != 1 {
			return nil, sec, fmt.Errorf("o painel gerencia um .conf por container; encontrados %d", len(files))
		}
		txt, err := readFile(files[0])
		if err != nil {
			return nil, sec, err
		}
		spec.WireGuard, sec, err = ParseWireGuard(txt)
		if err != nil {
			return nil, sec, err
		}
	case TypeSNX:
		txt, err := readFile(snxConfPath)
		if err != nil {
			return nil, sec, err
		}
		spec.SNX, sec.Password = ParseSNX(txt)
		spec.SNX.HealthcheckIP = env["SNX_HEALTHCHECK_IP"]
	default:
		return nil, sec, fmt.Errorf("tipo de VPN desconhecido; defina a label vpnhub.type no container")
	}
	spec.Normalize()
	return spec, sec, nil
}

// ParseWireGuard lê um wg-quick .conf (também usado no "importar .conf" do front).
func ParseWireGuard(txt string) (*WireGuard, Secrets, error) {
	w := &WireGuard{}
	sec := Secrets{PSK: map[string]string{}}
	section := ""
	var peer *WGPeer
	psk := ""
	flush := func() {
		if peer != nil {
			if psk != "" {
				peer.HasPSK = true
				sec.PSK[peer.PublicKey] = psk
			}
			w.Peers = append(w.Peers, *peer)
		}
		peer, psk = nil, ""
	}
	sc := bufio.NewScanner(strings.NewReader(txt))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if i := strings.IndexAny(line, "#;"); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") {
			flush()
			section = strings.ToLower(strings.Trim(line, "[] "))
			if section == "peer" {
				peer = &WGPeer{}
			}
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k, v = strings.ToLower(strings.TrimSpace(k)), strings.TrimSpace(v)
		join := func(cur, add string) string {
			if cur == "" {
				return add
			}
			return cur + ", " + add
		}
		switch section {
		case "interface":
			switch k {
			case "privatekey":
				sec.PrivateKey = v
			case "address":
				w.Address = join(w.Address, v)
			case "dns":
				w.DNS = join(w.DNS, v)
			case "mtu":
				w.MTU, _ = strconv.Atoi(v)
			case "listenport":
				w.ListenPort, _ = strconv.Atoi(v)
			}
		case "peer":
			switch k {
			case "publickey":
				peer.PublicKey = v
			case "presharedkey":
				psk = v
			case "endpoint":
				peer.Endpoint = v
			case "allowedips":
				peer.AllowedIPs = join(peer.AllowedIPs, v)
			case "persistentkeepalive":
				peer.Keepalive, _ = strconv.Atoi(v)
			}
		}
	}
	flush()
	if sec.PrivateKey == "" {
		return nil, sec, fmt.Errorf("config do WireGuard sem PrivateKey")
	}
	return w, sec, nil
}

// ParseSNX extrai os campos conhecidos de um config.toml do snx-rs; o resto vai para Extra.
// A senha do toml está em base64 (formato do snx-rs) e volta decodificada.
func ParseSNX(txt string) (*SNX, string) {
	n := &SNX{}
	password := ""
	var extra []string
	unq := func(v string) string {
		if s, err := strconv.Unquote(v); err == nil {
			return s
		}
		return strings.Trim(v, `"'`)
	}
	for _, raw := range strings.Split(txt, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			extra = append(extra, line)
			continue
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		if i := strings.Index(v, " #"); i >= 0 && !strings.HasPrefix(v, "[") {
			v = strings.TrimSpace(v[:i])
		}
		switch k {
		case "server-name":
			n.ServerName = unq(v)
		case "auth-type":
			if unq(v) == "password" { // chave antiga do exemplo do repositório
				n.LoginType = "vpn_Username_Password"
			}
		case "login-type":
			n.LoginType = unq(v)
		case "add-routes":
			n.Routes = append(n.Routes, splitList(unq(v))...)
		case "user-name":
			n.Username = unq(v)
		case "password":
			password = unq(v)
			if dec, err := base64.StdEncoding.DecodeString(password); err == nil {
				password = string(dec)
			}
		case "routes":
			for _, r := range strings.Split(strings.Trim(v, "[]"), ",") {
				if r = unq(strings.TrimSpace(r)); r != "" {
					n.Routes = append(n.Routes, r)
				}
			}
		case "if-name", "no-default-route", "default-route":
			// definidos pelo painel
		default:
			extra = append(extra, line)
		}
	}
	n.Extra = strings.Join(extra, "\n")
	return n, password
}
