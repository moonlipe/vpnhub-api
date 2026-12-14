package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

const (
	DesiredRunning = "running"
	DesiredStopped = "stopped"
)

type VPN struct {
	ID            int64     `json:"id"`
	ContainerName string    `json:"container_name"`
	Type          string    `json:"type"`
	DisplayName   string    `json:"display_name"`
	LatencyTarget string    `json:"latency_target"`
	Missing       bool      `json:"missing"`
	Managed       bool      `json:"managed"`
	Spec          string    `json:"-"`
	DesiredState  string    `json:"desired_state"`
	CreatedAt     time.Time `json:"created_at"`
}

const vpnCols = `id, container_name, type, display_name, latency_target, missing, managed, spec, desired_state, created_at`

func scanVPN(row interface{ Scan(...any) error }) (*VPN, error) {
	var v VPN
	var created int64
	err := row.Scan(&v.ID, &v.ContainerName, &v.Type, &v.DisplayName, &v.LatencyTarget, &v.Missing, &v.Managed, &v.Spec, &v.DesiredState, &created)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	v.CreatedAt = time.Unix(created, 0)
	return &v, nil
}

func (s *Store) ListVPNs(ctx context.Context) ([]VPN, error) {
	rows, err := s.reader.QueryContext(ctx, `SELECT `+vpnCols+` FROM vpns ORDER BY display_name COLLATE NOCASE`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []VPN{}
	for rows.Next() {
		v, err := scanVPN(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *v)
	}
	return out, rows.Err()
}

func (s *Store) VPNByID(ctx context.Context, id int64) (*VPN, error) {
	return scanVPN(s.reader.QueryRowContext(ctx, `SELECT `+vpnCols+` FROM vpns WHERE id = ?`, id))
}

func (s *Store) VPNByName(ctx context.Context, name string) (*VPN, error) {
	return scanVPN(s.reader.QueryRowContext(ctx, `SELECT `+vpnCols+` FROM vpns WHERE container_name = ?`, name))
}

func (s *Store) CreateVPN(ctx context.Context, containerName, typ string) error {
	t := now()
	_, err := s.writer.ExecContext(ctx,
		`INSERT INTO vpns (container_name, type, display_name, created_at, updated_at) VALUES (?, ?, ?, ?, ?)
		 ON CONFLICT(container_name) DO NOTHING`, containerName, typ, containerName, t, t)
	return err
}

func (s *Store) SetVPNMissing(ctx context.Context, id int64, missing bool) error {
	_, err := s.writer.ExecContext(ctx, `UPDATE vpns SET missing = ?, updated_at = ? WHERE id = ?`, b2i(missing), now(), id)
	return err
}

func (s *Store) UpdateVPNParams(ctx context.Context, id int64, displayName, latencyTarget string) error {
	_, err := s.writer.ExecContext(ctx,
		`UPDATE vpns SET display_name = ?, latency_target = ?, updated_at = ? WHERE id = ?`,
		displayName, latencyTarget, now(), id)
	return err
}

func (s *Store) DeleteVPN(ctx context.Context, id int64) error {
	res, err := s.writer.ExecContext(ctx, `DELETE FROM vpns WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) SaveManagedVPN(ctx context.Context, containerName, typ, displayName, latencyTarget, spec string) (int64, error) {
	t := now()
	var id int64
	err := s.writer.QueryRowContext(ctx,
		`INSERT INTO vpns (container_name, type, display_name, latency_target, managed, spec, created_at, updated_at)
		 VALUES (?, ?, ?, ?, 1, ?, ?, ?)
		 ON CONFLICT(container_name) DO UPDATE SET type = excluded.type, display_name = excluded.display_name,
		   latency_target = excluded.latency_target, managed = 1, spec = excluded.spec, updated_at = excluded.updated_at
		 RETURNING id`, containerName, typ, displayName, latencyTarget, spec, t, t).Scan(&id)
	return id, err
}

func (s *Store) SetDesiredState(ctx context.Context, id int64, state string) error {
	_, err := s.writer.ExecContext(ctx, `UPDATE vpns SET desired_state = ?, updated_at = ? WHERE id = ?`, state, now(), id)
	return err
}

func (s *Store) InitDesiredState(ctx context.Context, id int64, state string) error {
	_, err := s.writer.ExecContext(ctx, `UPDATE vpns SET desired_state = ? WHERE id = ? AND desired_state = ''`, state, id)
	return err
}

func (s *Store) GetMeta(ctx context.Context, key string) (string, error) {
	var v string
	err := s.reader.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ?`, "meta."+key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return v, err
}

func (s *Store) SetMeta(ctx context.Context, key, value string) error {
	_, err := s.writer.ExecContext(ctx,
		`INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, "meta."+key, value)
	return err
}
