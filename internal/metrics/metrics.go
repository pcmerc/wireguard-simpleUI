// Package metrics exposes WireGuard client statistics for Prometheus and as
// JSON.
package metrics

import (
	"context"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/pcmerc/wireguard-simpleui/internal/store"
	"github.com/pcmerc/wireguard-simpleui/internal/wg"
)

// ClientMetric is the JSON representation of one client.
type ClientMetric struct {
	ID              string `json:"id"`
	Name            string `json:"name"`
	Enabled         bool   `json:"enabled"`
	Connected       bool   `json:"connected"`
	Endpoint        string `json:"endpoint,omitempty"`
	LatestHandshake int64  `json:"latest_handshake,omitempty"`
	RxBytes         int64  `json:"rx_bytes"`
	TxBytes         int64  `json:"tx_bytes"`
	ExpiresAt       int64  `json:"expires_at,omitempty"`
}

// Snapshot is the JSON metrics document.
type Snapshot struct {
	GeneratedAt      int64          `json:"generated_at"`
	Interface        string         `json:"interface"`
	ClientsTotal     int            `json:"clients_total"`
	ClientsEnabled   int            `json:"clients_enabled"`
	ClientsConnected int            `json:"clients_connected"`
	RxBytesTotal     int64          `json:"rx_bytes_total"`
	TxBytesTotal     int64          `json:"tx_bytes_total"`
	Clients          []ClientMetric `json:"clients"`
}

// Source provides the data for metrics.
type Source struct {
	Store *store.Store
	// Stats returns every peer's statistics, by public key.
	Stats     func() map[string]wg.PeerStat
	Interface string
}

// Build creates a snapshot.
func (s *Source) Build(ctx context.Context) (*Snapshot, error) {
	clients, err := s.Store.ListClients(ctx, store.ClientScope{All: true})
	if err != nil {
		return nil, err
	}
	now := time.Now()
	stats := s.Stats()
	snap := &Snapshot{GeneratedAt: now.Unix(), Interface: s.Interface, ClientsTotal: len(clients), Clients: []ClientMetric{}}
	for _, c := range clients {
		m := ClientMetric{ID: c.ID, Name: c.Name, Enabled: c.Enabled, ExpiresAt: c.ExpiresAt}
		if c.Enabled {
			snap.ClientsEnabled++
		}
		if st, ok := stats[c.PublicKey]; ok {
			m.RxBytes, m.TxBytes, m.Endpoint = st.RxBytes, st.TxBytes, st.Endpoint
			if !st.LatestHandshake.IsZero() {
				m.LatestHandshake = st.LatestHandshake.Unix()
			}
			m.Connected = wg.IsConnected(st, now)
		}
		if m.Connected {
			snap.ClientsConnected++
		}
		snap.RxBytesTotal = wg.AddBytes(snap.RxBytesTotal, m.RxBytes)
		snap.TxBytesTotal = wg.AddBytes(snap.TxBytesTotal, m.TxBytes)
		snap.Clients = append(snap.Clients, m)
	}
	return snap, nil
}

var (
	labels       = []string{"interface", "client_id", "client_name"}
	descRx       = prometheus.NewDesc("wgsui_client_receive_bytes_total", "Bytes received from the client.", labels, nil)
	descTx       = prometheus.NewDesc("wgsui_client_transmit_bytes_total", "Bytes sent to the client.", labels, nil)
	descHS       = prometheus.NewDesc("wgsui_client_latest_handshake_seconds", "Unix time of the latest handshake (0 = never).", labels, nil)
	descConn     = prometheus.NewDesc("wgsui_client_connected", "1 if the client completed a handshake within the last 3 minutes.", labels, nil)
	descEnabled  = prometheus.NewDesc("wgsui_client_enabled", "1 if the client is enabled.", labels, nil)
	descExpires  = prometheus.NewDesc("wgsui_client_expires_at_seconds", "Unix time the client expires (0 = never).", labels, nil)
	descTotal    = prometheus.NewDesc("wgsui_clients", "Number of clients by state.", []string{"interface", "state"}, nil)
	descScrapeOK = prometheus.NewDesc("wgsui_scrape_success", "1 if metrics were collected successfully.", nil, nil)
)

// Collector implements prometheus.Collector.
type Collector struct{ Src *Source }

// Describe implements prometheus.Collector.
func (c *Collector) Describe(ch chan<- *prometheus.Desc) {
	for _, d := range []*prometheus.Desc{descRx, descTx, descHS, descConn, descEnabled, descExpires, descTotal, descScrapeOK} {
		ch <- d
	}
}

// Collect implements prometheus.Collector.
func (c *Collector) Collect(ch chan<- prometheus.Metric) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	snap, err := c.Src.Build(ctx)
	if err != nil {
		ch <- prometheus.MustNewConstMetric(descScrapeOK, prometheus.GaugeValue, 0)
		return
	}
	ch <- prometheus.MustNewConstMetric(descScrapeOK, prometheus.GaugeValue, 1)
	b2f := func(b bool) float64 {
		if b {
			return 1
		}
		return 0
	}
	for _, m := range snap.Clients {
		lv := []string{snap.Interface, m.ID, m.Name}
		ch <- prometheus.MustNewConstMetric(descRx, prometheus.CounterValue, float64(m.RxBytes), lv...)
		ch <- prometheus.MustNewConstMetric(descTx, prometheus.CounterValue, float64(m.TxBytes), lv...)
		ch <- prometheus.MustNewConstMetric(descHS, prometheus.GaugeValue, float64(m.LatestHandshake), lv...)
		ch <- prometheus.MustNewConstMetric(descConn, prometheus.GaugeValue, b2f(m.Connected), lv...)
		ch <- prometheus.MustNewConstMetric(descEnabled, prometheus.GaugeValue, b2f(m.Enabled), lv...)
		ch <- prometheus.MustNewConstMetric(descExpires, prometheus.GaugeValue, float64(m.ExpiresAt), lv...)
	}
	ch <- prometheus.MustNewConstMetric(descTotal, prometheus.GaugeValue, float64(snap.ClientsTotal), snap.Interface, "total")
	ch <- prometheus.MustNewConstMetric(descTotal, prometheus.GaugeValue, float64(snap.ClientsEnabled), snap.Interface, "enabled")
	ch <- prometheus.MustNewConstMetric(descTotal, prometheus.GaugeValue, float64(snap.ClientsConnected), snap.Interface, "connected")
}
