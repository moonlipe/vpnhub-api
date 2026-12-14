package podman

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
)

// rawBody é enviado como está (octet-stream) em vez de JSON.
type rawBody []byte

// ---------------------------------------------------------------- secrets

// CreateSecret grava um secret do Podman (o valor nunca volta pela API do painel).
func (c *Client) CreateSecret(ctx context.Context, name string, value []byte, labels map[string]string) error {
	q := url.Values{"name": {name}, "driver": {"file"}}
	for k, v := range labels {
		q.Add("labels", k+"="+v)
	}
	resp, err := c.do(ctx, http.MethodPost, "/secrets/create", q, rawBody(value))
	if err != nil {
		return err
	}
	resp.Body.Close()
	return nil
}

// SecretValue lê o conteúdo de um secret (uso interno: regenerar configs).
func (c *Client) SecretValue(ctx context.Context, name string) ([]byte, error) {
	var out struct {
		SecretData string `json:"SecretData"`
	}
	if err := c.getJSON(ctx, "/secrets/"+url.PathEscape(name)+"/json", url.Values{"showsecret": {"true"}}, &out); err != nil {
		return nil, err
	}
	return []byte(out.SecretData), nil
}

// RemoveSecret apaga um secret; inexistente não é erro.
func (c *Client) RemoveSecret(ctx context.Context, name string) error {
	resp, err := c.do(ctx, http.MethodDelete, "/secrets/"+url.PathEscape(name), nil, nil)
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	resp.Body.Close()
	return nil
}

// ListSecrets devolve os nomes dos secrets existentes.
func (c *Client) ListSecrets(ctx context.Context) ([]string, error) {
	var out []struct {
		Spec struct {
			Name string `json:"Name"`
		} `json:"Spec"`
	}
	if err := c.getJSON(ctx, "/secrets/json", nil, &out); err != nil {
		return nil, err
	}
	names := make([]string, 0, len(out))
	for _, s := range out {
		names = append(names, s.Spec.Name)
	}
	return names, nil
}

// ---------------------------------------------------------------- imagens

// EnsureImage baixa a imagem se ela ainda não existir localmente.
func (c *Client) EnsureImage(ctx context.Context, ref string) error {
	resp, err := c.do(ctx, http.MethodGet, "/images/"+url.PathEscape(ref)+"/exists", nil, nil)
	if err == nil {
		resp.Body.Close()
		return nil
	}
	if !errors.Is(err, ErrNotFound) {
		return err
	}
	resp, err = c.do(ctx, http.MethodPost, "/images/pull", url.Values{"reference": {ref}, "quiet": {"true"}}, nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	dec := json.NewDecoder(resp.Body)
	for {
		var m struct {
			Error string `json:"error"`
		}
		if err := dec.Decode(&m); err == io.EOF {
			return nil
		} else if err != nil {
			return fmt.Errorf("pull %s: %w", ref, err)
		}
		if m.Error != "" {
			return fmt.Errorf("pull %s: %s", ref, m.Error)
		}
	}
}

// ---------------------------------------------------------------- containers

type SecretMount struct {
	Source string `json:"Source"`
	Target string `json:"Target"`
	UID    uint32 `json:"UID"`
	GID    uint32 `json:"GID"`
	Mode   uint32 `json:"Mode"`
}

type NamedVolume struct {
	Name    string   `json:"Name"`
	Dest    string   `json:"Dest"`
	Options []string `json:"Options"`
}

type PortMapping struct {
	HostIP        string `json:"host_ip,omitempty"`
	ContainerPort uint16 `json:"container_port"`
	HostPort      uint16 `json:"host_port"`
	Protocol      string `json:"protocol"`
}

type Device struct {
	Path string `json:"path"`
}

// CreateSpec é o subconjunto do SpecGenerator do libpod usado pelo painel.
type CreateSpec struct {
	Name          string            `json:"name"`
	Image         string            `json:"image"`
	Labels        map[string]string `json:"labels,omitempty"`
	Env           map[string]string `json:"env,omitempty"`
	SecretEnv     map[string]string `json:"secret_env,omitempty"`
	Secrets       []SecretMount     `json:"secrets,omitempty"`
	Volumes       []NamedVolume     `json:"volumes,omitempty"`
	PortMappings  []PortMapping     `json:"portmappings,omitempty"`
	Devices       []Device          `json:"devices,omitempty"`
	Sysctl        map[string]string `json:"sysctl,omitempty"`
	Privileged    bool              `json:"privileged"`
	RestartPolicy string            `json:"restart_policy,omitempty"`
}

func (c *Client) Create(ctx context.Context, spec CreateSpec) error {
	resp, err := c.do(ctx, http.MethodPost, "/containers/create", nil, spec)
	if err != nil {
		return err
	}
	resp.Body.Close()
	return nil
}

// Remove apaga o container (forçando a parada); inexistente não é erro.
func (c *Client) Remove(ctx context.Context, name string) error {
	resp, err := c.do(ctx, http.MethodDelete, "/containers/"+url.PathEscape(name),
		url.Values{"force": {"true"}, "timeout": {"20"}}, nil)
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	resp.Body.Close()
	return nil
}

// RemoveVolume apaga um volume nomeado; inexistente não é erro.
func (c *Client) RemoveVolume(ctx context.Context, name string) error {
	resp, err := c.do(ctx, http.MethodDelete, "/volumes/"+url.PathEscape(name), nil, nil)
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	resp.Body.Close()
	return nil
}
