// Package probe 出口 IP 探测与去重(FR-7)。
package probe

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"usque-admin/internal/store"
)

// Result 一次探测结果。
type Result struct {
	EgressIP string `json:"egress_ip"`
	Colo     string `json:"colo"`
	Warp     string `json:"warp"`
}

const traceURL = "https://cloudflare.com/cdn-cgi/trace"

// Probe 经实例代理端口请求 cdn-cgi/trace,15s 超时。
func Probe(mode, bindAddr string, port int) (*Result, error) {
	return ProbeWithTimeout(mode, bindAddr, port, 15*time.Second)
}

// ProbeWithTimeout 同 Probe,超时可调(连通遍历用短超时加速扫描)。
func ProbeWithTimeout(mode, bindAddr string, port int, timeout time.Duration) (*Result, error) {
	scheme := "socks5"
	if mode == "http" {
		scheme = "http"
	}
	host := bindAddr
	if host == "0.0.0.0" || host == "" {
		host = "127.0.0.1"
	}
	proxyURL, err := url.Parse(fmt.Sprintf("%s://%s:%d", scheme, host, port))
	if err != nil {
		return nil, err
	}
	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		Timeout:   timeout,
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout+time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", traceURL, nil)
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8192))
	if err != nil {
		return nil, err
	}
	r := &Result{}
	for _, line := range strings.Split(string(body), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		switch k {
		case "ip":
			r.EgressIP = v
		case "colo":
			r.Colo = v
		case "warp":
			r.Warp = v
		}
	}
	if r.EgressIP == "" {
		return nil, fmt.Errorf("trace 响应缺少 ip 字段")
	}
	return r, nil
}

// PortResult 端点单端口 TCP 拨测结果。
type PortResult struct {
	Port      int    `json:"port"`
	OK        bool   `json:"ok"`
	LatencyMS int64  `json:"latency_ms"`
	Err       string `json:"err,omitempty"`
}

// EndpointResult 一个端点的探测结果。
type EndpointResult struct {
	IP       string       `json:"ip"`
	ProbedAt time.Time    `json:"probed_at"`
	Ports    []PortResult `json:"ports"`
}

// BestLatencyMS 最快可用端口延迟;全部失败返回 -1。
func (r *EndpointResult) BestLatencyMS() int64 {
	best := int64(-1)
	for _, p := range r.Ports {
		if p.OK && (best < 0 || p.LatencyMS < best) {
			best = p.LatencyMS
		}
	}
	return best
}

// ProbeEndpoint 对端点 IP 的各 connect-port 并发 TCP 拨测(连通性/延迟)。
// 说明:仅测 TCP 可达性,QUIC/UDP 实际隧道质量可能不同。
func ProbeEndpoint(ip string, ports []int) *EndpointResult {
	res := &EndpointResult{IP: ip, ProbedAt: time.Now(), Ports: make([]PortResult, len(ports))}
	var wg sync.WaitGroup
	for i, port := range ports {
		wg.Add(1)
		go func(i, port int) {
			defer wg.Done()
			start := time.Now()
			conn, err := net.DialTimeout("tcp", net.JoinHostPort(ip, strconv.Itoa(port)), 3*time.Second)
			latency := time.Since(start).Milliseconds()
			if err != nil {
				res.Ports[i] = PortResult{Port: port, OK: false, Err: err.Error()}
				return
			}
			conn.Close()
			res.Ports[i] = PortResult{Port: port, OK: true, LatencyMS: latency}
		}(i, port)
	}
	wg.Wait()
	return res
}

// Deduper 出口 IP 去重器。
type Deduper struct {
	store *store.Store
	// 设置读取
	retryMaxFn       func() int
	exhaustNFn       func() int
	endpointsFn      func() []string
	connectPortsFn   func() []int
	patrolIntervalFn func() int
	// 回调:重启实例换端点组合(由 manager 提供)
	restartFn func(inst *store.Instance, connectPort int) error
}

func New(st *store.Store, retryMaxFn, exhaustNFn func() int, patrolFn func() int,
	endpointsFn func() []string, portsFn func() []int,
	restartFn func(inst *store.Instance, connectPort int) error) *Deduper {
	return &Deduper{store: st, retryMaxFn: retryMaxFn, exhaustNFn: exhaustNFn,
		patrolIntervalFn: patrolFn, endpointsFn: endpointsFn, connectPortsFn: portsFn, restartFn: restartFn}
}

// CheckAndDedupe 对刚启动的实例执行首探测 + 重复时换 connect-port 重连。
// 穷尽判定:连续 N 次同一出口 IP 即停,标记 exhausted。
func (d *Deduper) CheckAndDedupe(inst *store.Instance) {
	res, err := Probe(inst.Mode, inst.BindAddr, inst.Port)
	if err != nil {
		return // 探测失败不计
	}
	d.store.UpdateInstanceEgress(inst.ID, res.EgressIP, res.Colo, false, "")

	// 是否与其他运行中实例出口重复
	instances, err := d.store.ListInstances()
	if err != nil {
		return
	}
	dup := false
	for _, other := range instances {
		if other.ID != inst.ID && other.Status == "running" && other.EgressIP == res.EgressIP && other.EgressIP != "" {
			dup = true
			break
		}
	}
	if !dup {
		return
	}

	maxRetry := d.retryMaxFn()
	exhaustN := d.exhaustNFn()
	ports := d.connectPortsFn()
	sameIPStreak := 1
	for i := 0; i < maxRetry; i++ {
		// 换 connect-port 重启(同 PoP 内换边缘节点)
		connectPort := 443
		if len(ports) > 0 {
			connectPort = ports[i%len(ports)]
		}
		if err := d.restartFn(inst, connectPort); err != nil {
			break
		}
		// 重启会删旧建新实例记录(ID 变化),必须重取,否则后续状态更新落空
		cur, err := d.store.GetInstanceByProfile(inst.ProfileID)
		if err != nil {
			continue
		}
		inst = cur
		time.Sleep(5 * time.Second) // 等待实例起来
		res2, err := Probe(inst.Mode, inst.BindAddr, inst.Port)
		if err != nil {
			continue
		}
		if res2.EgressIP == res.EgressIP {
			sameIPStreak++
			if sameIPStreak >= exhaustN {
				d.store.UpdateInstanceEgress(inst.ID, res2.EgressIP, res2.Colo, true, "exhausted")
				return
			}
			continue
		}
		// 得到新出口:检查是否仍与他人重复
		dup2 := false
		instances, _ := d.store.ListInstances()
		for _, other := range instances {
			if other.ID != inst.ID && other.Status == "running" && other.EgressIP == res2.EgressIP && other.EgressIP != "" {
				dup2 = true
				break
			}
		}
		d.store.UpdateInstanceEgress(inst.ID, res2.EgressIP, res2.Colo, dup2, "")
		if !dup2 {
			return
		}
		res = res2
	}
	d.store.UpdateInstanceEgress(inst.ID, res.EgressIP, res.Colo, true, "dup")
}

// Patrol 低频巡检:发现重复仅标记告警,不自动重连(FR-7.4)。
func (d *Deduper) Patrol() {
	instances, err := d.store.ListInstances()
	if err != nil {
		return
	}
	// 记录探测结果
	seen := map[string]int64{} // egressIP -> instanceID
	for _, inst := range instances {
		if inst.Status != "running" {
			continue
		}
		res, err := Probe(inst.Mode, inst.BindAddr, inst.Port)
		if err != nil {
			continue
		}
		dup := false
		if owner, ok := seen[res.EgressIP]; ok && owner != inst.ID {
			dup = true
		}
		seen[res.EgressIP] = inst.ID
		d.store.UpdateInstanceEgress(inst.ID, res.EgressIP, res.Colo, dup, inst.DedupState)
	}
}

// RunPatrol 周期巡检循环。
func (d *Deduper) RunPatrol(stop chan struct{}) {
	for {
		interval := d.patrolIntervalFn()
		if interval <= 0 {
			interval = 600
		}
		select {
		case <-time.After(time.Duration(interval) * time.Second):
			d.Patrol()
		case <-stop:
			return
		}
	}
}
