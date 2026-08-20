// Package probe 出口 IP 探测与去重(FR-7)。
package probe

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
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
		Timeout:   15 * time.Second,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 16*time.Second)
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
