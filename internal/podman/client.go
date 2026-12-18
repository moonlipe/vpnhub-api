// Package podman é um cliente mínimo da API REST libpod via socket unix.
package podman

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// apiPrefix usa a versão mínima suportada pelas APIs usadas aqui; o Podman 4+
// aceita versões mais antigas que a sua.
const apiPrefix = "http://podman/v4.0.0/libpod"

var ErrNotFound = errors.New("container não encontrado")

type Client struct {
	http *http.Client
}

func New(socket string) *Client {
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", socket)
		},
		// podman.service é ativado por socket e encerra após ocioso; evitar reúso de conexão Unix evita EOF.
		DisableKeepAlives: true,
	}
	return &Client{http: &http.Client{Transport: tr}}
}

// Container é o resumo retornado por GET /containers/json.
type Container struct {
	ID        string            `json:"Id"`
	Names     []string          `json:"Names"`
	Image     string            `json:"Image"`
	State     string            `json:"State"`
	Labels    map[string]string `json:"Labels"`
	Created   time.Time         `json:"Created"`
	StartedAt int64             `json:"StartedAt"`
	ExitedAt  int64             `json:"ExitedAt"`
	ExitCode  int               `json:"ExitCode"`
	Ports     []Port            `json:"Ports"`
	Mounts    []string          `json:"Mounts"`
	// AutoRemove: criado com --rm (uso pontual da imagem, não um túnel).
	AutoRemove bool `json:"AutoRemove"`
	IsInfra    bool `json:"IsInfra"`
}

type Port struct {
	HostIP        string `json:"host_ip"`
	ContainerPort int    `json:"container_port"`
	HostPort      int    `json:"host_port"`
	Range         int    `json:"range"`
	Protocol      string `json:"protocol"`
}

func (c Container) Name() string {
	if len(c.Names) > 0 {
		return strings.TrimPrefix(c.Names[0], "/")
	}
	return c.ID
}

// Inspect traz só os campos usados pelo painel. Config.Env contém segredos
// (VPN_PASSWORD etc.): nunca repassar para a API do painel.
type Inspect struct {
	ID     string `json:"Id"`
	Name   string `json:"Name"`
	Config struct {
		Env    []string          `json:"Env"`
		Labels map[string]string `json:"Labels"`
	} `json:"Config"`
	State struct {
		Status      string  `json:"Status"`
		Health      *Health `json:"Health"`
		Healthcheck *Health `json:"Healthcheck"` // nome antigo (Podman 4.x)
	} `json:"State"`
	Mounts []struct {
		Type        string `json:"Type"`
		Name        string `json:"Name"`
		Source      string `json:"Source"`
		Destination string `json:"Destination"`
	} `json:"Mounts"`
	HostConfig struct {
		// NetworkMode "container:<id>" = usa a rede de outro container (network_mode do compose).
		NetworkMode  string `json:"NetworkMode"`
		PortBindings map[string][]struct {
			HostIP   string `json:"HostIp"`
			HostPort string `json:"HostPort"`
		} `json:"PortBindings"`
	} `json:"HostConfig"`
}

type Health struct {
	Status        string `json:"Status"`
	FailingStreak int    `json:"FailingStreak"`
}

func (i *Inspect) HealthStatus() string {
	if i.State.Health != nil && i.State.Health.Status != "" {
		return i.State.Health.Status
	}
	if i.State.Healthcheck != nil {
		return i.State.Healthcheck.Status
	}
	return ""
}

func (c *Client) do(ctx context.Context, method, path string, q url.Values, body any) (*http.Response, error) {
	var rd io.Reader
	ct := ""
	switch b := body.(type) {
	case nil:
	case rawBody:
		rd, ct = bytes.NewReader(b), "application/octet-stream"
	default:
		js, err := json.Marshal(b)
		if err != nil {
			return nil, err
		}
		rd, ct = bytes.NewReader(js), "application/json"
	}
	u := apiPrefix + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return nil, err
	}
	if ct != "" {
		req.Header.Set("Content-Type", ct)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("podman: %w", err)
	}
	if resp.StatusCode == http.StatusNotFound {
		resp.Body.Close()
		return nil, ErrNotFound
	}
	if resp.StatusCode >= 400 {
		defer resp.Body.Close()
		var e struct {
			Message string `json:"message"`
		}
		_ = json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&e)
		return nil, fmt.Errorf("podman %s %s: %d %s", method, path, resp.StatusCode, e.Message)
	}
	return resp, nil
}

func (c *Client) getJSON(ctx context.Context, path string, q url.Values, out any) error {
	resp, err := c.do(ctx, http.MethodGet, path, q, nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	return json.NewDecoder(resp.Body).Decode(out)
}

func (c *Client) Ping(ctx context.Context) error {
	resp, err := c.do(ctx, http.MethodGet, "/_ping", nil, nil)
	if err != nil {
		return err
	}
	resp.Body.Close()
	return nil
}

func (c *Client) List(ctx context.Context) ([]Container, error) {
	var out []Container
	err := c.getJSON(ctx, "/containers/json", url.Values{"all": {"true"}}, &out)
	return out, err
}

func (c *Client) Inspect(ctx context.Context, name string) (*Inspect, error) {
	var out Inspect
	if err := c.getJSON(ctx, "/containers/"+url.PathEscape(name)+"/json", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// post executa uma ação simples; 304 (já iniciado/parado) não é erro.
func (c *Client) post(ctx context.Context, path string, q url.Values) error {
	resp, err := c.do(ctx, http.MethodPost, path, q, nil)
	if err != nil {
		return err
	}
	resp.Body.Close()
	return nil
}

func (c *Client) Start(ctx context.Context, name string) error {
	return c.post(ctx, "/containers/"+url.PathEscape(name)+"/start", nil)
}

func (c *Client) Stop(ctx context.Context, name string, timeout time.Duration) error {
	return c.post(ctx, "/containers/"+url.PathEscape(name)+"/stop",
		url.Values{"timeout": {strconv.Itoa(int(timeout.Seconds()))}})
}

func (c *Client) Restart(ctx context.Context, name string, timeout time.Duration) error {
	return c.post(ctx, "/containers/"+url.PathEscape(name)+"/restart",
		url.Values{"t": {strconv.Itoa(int(timeout.Seconds()))}})
}

// Logs devolve o stream de stdout/stderr do container (fechar após o uso).
func (c *Client) Logs(ctx context.Context, name string, tail int, follow bool) (io.ReadCloser, error) {
	q := url.Values{
		"stdout":     {"true"},
		"stderr":     {"true"},
		"tail":       {strconv.Itoa(tail)},
		"follow":     {strconv.FormatBool(follow)},
		"timestamps": {"false"},
	}
	resp, err := c.do(ctx, http.MethodGet, "/containers/"+url.PathEscape(name)+"/logs", q, nil)
	if err != nil {
		return nil, err
	}
	return resp.Body, nil
}

// Event é um evento de container do stream /events.
type Event struct {
	Type         string `json:"Type"`
	Action       string `json:"Action"`
	Status       string `json:"status"`
	HealthStatus string `json:"HealthStatus"`
	Time         int64  `json:"time"`
	Actor        struct {
		ID         string            `json:"ID"`
		Attributes map[string]string `json:"Attributes"`
	} `json:"Actor"`
}

func (e Event) Name() string { return e.Actor.Attributes["name"] }

// Events abre o stream de eventos de containers (fechar após o uso).
func (c *Client) Events(ctx context.Context) (*json.Decoder, io.Closer, error) {
	q := url.Values{"stream": {"true"}, "filters": {`{"type":["container"]}`}}
	resp, err := c.do(ctx, http.MethodGet, "/events", q, nil)
	if err != nil {
		return nil, nil, err
	}
	return json.NewDecoder(resp.Body), resp.Body, nil
}

// Exec roda cmd dentro do container e devolve o stream de saída (stdout+stderr).
func (c *Client) Exec(ctx context.Context, name string, cmd []string) (io.ReadCloser, error) {
	resp, err := c.do(ctx, http.MethodPost, "/containers/"+url.PathEscape(name)+"/exec", nil, map[string]any{
		"AttachStdout": true,
		"AttachStderr": true,
		"Cmd":          cmd,
	})
	if err != nil {
		return nil, err
	}
	var created struct {
		ID string `json:"Id"`
	}
	err = json.NewDecoder(resp.Body).Decode(&created)
	resp.Body.Close()
	if err != nil {
		return nil, fmt.Errorf("podman exec: %w", err)
	}
	resp, err = c.do(ctx, http.MethodPost, "/exec/"+created.ID+"/start", nil, map[string]any{"Detach": false, "Tty": false})
	if err != nil {
		return nil, err
	}
	return resp.Body, nil
}

// ExecOutput roda cmd e devolve a saída completa (limitada a max bytes).
func (c *Client) ExecOutput(ctx context.Context, name string, cmd []string, max int64) ([]byte, error) {
	rc, err := c.Exec(ctx, name, cmd)
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	var buf bytes.Buffer
	err = ForEachLine(rc, func(_ string, line string) error {
		if int64(buf.Len()+len(line)+1) > max {
			return io.EOF
		}
		buf.WriteString(line)
		buf.WriteByte('\n')
		return nil
	})
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	return buf.Bytes(), nil
}

// ForEachLine lê um stream de logs/exec do Podman, que pode vir multiplexado
// (cabeçalho de 8 bytes: [stream,0,0,0,tamanho uint32 BE]) ou cru, e chama fn
// para cada linha com o nome do stream ("stdout"/"stderr").
func ForEachLine(r io.Reader, fn func(stream, line string) error) error {
	br := bufio.NewReaderSize(r, 64<<10)
	head, err := br.Peek(8)
	if err != nil {
		if errors.Is(err, io.EOF) && len(head) == 0 {
			return nil
		}
		if !errors.Is(err, io.EOF) {
			return err
		}
	}
	if !isFrameHeader(head) {
		return scanLines(br, "stdout", fn)
	}

	partial := map[string]string{}
	hdr := make([]byte, 8)
	for {
		if _, err := io.ReadFull(br, hdr); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				break
			}
			return err
		}
		stream := "stdout"
		if hdr[0] == 2 {
			stream = "stderr"
		}
		size := binary.BigEndian.Uint32(hdr[4:])
		payload := make([]byte, size)
		if _, err := io.ReadFull(br, payload); err != nil {
			return err
		}
		data := partial[stream] + string(payload)
		for {
			i := strings.IndexByte(data, '\n')
			if i < 0 {
				break
			}
			if err := fn(stream, strings.TrimRight(data[:i], "\r")); err != nil {
				return err
			}
			data = data[i+1:]
		}
		partial[stream] = data
	}
	for stream, rest := range partial {
		if rest != "" {
			if err := fn(stream, rest); err != nil {
				return err
			}
		}
	}
	return nil
}

func isFrameHeader(h []byte) bool {
	return len(h) == 8 && h[0] <= 2 && h[1] == 0 && h[2] == 0 && h[3] == 0
}

func scanLines(r io.Reader, stream string, fn func(stream, line string) error) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		if err := fn(stream, strings.TrimRight(sc.Text(), "\r")); err != nil {
			return err
		}
	}
	return sc.Err()
}
