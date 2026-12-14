package store

import (
	"context"
	"strings"
	"time"
)

type Sample struct {
	VPNID     int64
	At        time.Time
	RxBytes   uint64
	TxBytes   uint64
	Up        bool
	LatencyMs *float64
}

func (s *Store) AddSample(ctx context.Context, x Sample) error {
	var lat float64
	var latN int
	if x.LatencyMs != nil {
		lat, latN = *x.LatencyMs, 1
	}
	_, err := s.writer.ExecContext(ctx,
		`INSERT INTO samples (vpn_id, minute, rx_bytes, tx_bytes, up_n, total_n, lat_sum, lat_n)
		 VALUES (?, ?, ?, ?, ?, 1, ?, ?)
		 ON CONFLICT(vpn_id, minute) DO UPDATE SET
		   rx_bytes = rx_bytes + excluded.rx_bytes, tx_bytes = tx_bytes + excluded.tx_bytes,
		   up_n = up_n + excluded.up_n, total_n = total_n + 1,
		   lat_sum = lat_sum + excluded.lat_sum, lat_n = lat_n + excluded.lat_n`,
		x.VPNID, x.At.Unix()/60, int64(x.RxBytes), int64(x.TxBytes), b2i(x.Up), lat, latN)
	return err
}

type TrafficPoint struct {
	T     time.Time `json:"t"`
	RxBps float64   `json:"rx_bps"`
	TxBps float64   `json:"tx_bps"`
}

func vpnIn(ids []int64, args *[]any) string {
	ph := make([]string, len(ids))
	for i, id := range ids {
		ph[i] = "?"
		*args = append(*args, id)
	}
	return "vpn_id IN (" + strings.Join(ph, ",") + ")"
}

func (s *Store) Traffic(ctx context.Context, ids []int64, since time.Time, bucket time.Duration) ([]TrafficPoint, error) {
	out := []TrafficPoint{}
	if len(ids) == 0 {
		return out, nil
	}
	bm := int64(bucket / time.Minute)
	if bm < 1 {
		bm = 1
	}
	args := []any{bm, bm}
	where := vpnIn(ids, &args)
	args = append(args, since.Unix()/60)
	rows, err := s.reader.QueryContext(ctx,
		`SELECT (minute / ?) * ? AS b, SUM(rx_bytes), SUM(tx_bytes) FROM samples
		 WHERE `+where+` AND minute >= ? GROUP BY b ORDER BY b`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	secs := float64(bm * 60)
	for rows.Next() {
		var b, rx, tx int64
		if err := rows.Scan(&b, &rx, &tx); err != nil {
			return nil, err
		}
		out = append(out, TrafficPoint{T: time.Unix(b*60, 0), RxBps: float64(rx) * 8 / secs, TxBps: float64(tx) * 8 / secs})
	}
	return out, rows.Err()
}

type TrafficSummary struct {
	PeakBps      float64    `json:"peak_bps"`
	PeakAt       *time.Time `json:"peak_at,omitempty"`
	Availability *float64   `json:"availability"`
	LatencyAvgMs *float64   `json:"latency_avg_ms"`
}

func (s *Store) Summary(ctx context.Context, ids []int64, since time.Time) (TrafficSummary, error) {
	var sum TrafficSummary
	if len(ids) == 0 {
		return sum, nil
	}
	args := []any{}
	where := vpnIn(ids, &args)
	args = append(args, since.Unix()/60)
	var peakMin, peakBytes int64
	err := s.reader.QueryRowContext(ctx,
		`SELECT minute, SUM(rx_bytes + tx_bytes) AS t FROM samples WHERE `+where+` AND minute >= ?
		 GROUP BY minute ORDER BY t DESC LIMIT 1`, args...).Scan(&peakMin, &peakBytes)
	if err == nil && peakBytes > 0 {
		t := time.Unix(peakMin*60, 0)
		sum.PeakBps, sum.PeakAt = float64(peakBytes)*8/60, &t
	}
	var up, total, latN int64
	var latSum float64
	if err := s.reader.QueryRowContext(ctx,
		`SELECT COALESCE(SUM(up_n),0), COALESCE(SUM(total_n),0), COALESCE(SUM(lat_sum),0), COALESCE(SUM(lat_n),0)
		 FROM samples WHERE `+where+` AND minute >= ?`, args...).Scan(&up, &total, &latSum, &latN); err != nil {
		return sum, err
	}
	if total > 0 {
		a := float64(up) / float64(total)
		sum.Availability = &a
	}
	if latN > 0 {
		l := latSum / float64(latN)
		sum.LatencyAvgMs = &l
	}
	return sum, nil
}

func (s *Store) PurgeSamples(ctx context.Context, before time.Time) error {
	_, err := s.writer.ExecContext(ctx, `DELETE FROM samples WHERE minute < ?`, before.Unix()/60)
	return err
}
