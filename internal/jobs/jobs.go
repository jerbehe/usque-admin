// Package jobs 注册任务队列:串行执行防风控,失败退避重试。
package jobs

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"time"

	"usque-admin/internal/manager"
	"usque-admin/internal/store"
)

// RegisterParams 单次注册参数。
type RegisterParams struct {
	Name      string `json:"name"`
	Locale    string `json:"locale,omitempty"`
	Model     string `json:"model,omitempty"`
	JWT       string `json:"jwt,omitempty"`
	AcceptTos bool   `json:"accept_tos"`
}

// usqueConfigFile 注册生成的配置文件结构(仅取所需字段)。
type usqueConfigFile struct {
	IPv4 string `json:"ipv4"`
	IPv6 string `json:"ipv6"`
}

// Worker 串行注册 worker。
type Worker struct {
	store   *store.Store
	manager *manager.Manager
	queue   chan int64 // job id

	intervalFn func() int    // 任务间隔(秒)
	retryFn    func() int    // 重试次数
	retryGapFn func() int    // 重试间隔(秒)
	dataDirFn  func() string // 数据目录
}

func New(st *store.Store, m *manager.Manager,
	intervalFn, retryFn, retryGapFn func() int, dataDirFn func() string) *Worker {
	return &Worker{
		store: st, manager: m, queue: make(chan int64, 256),
		intervalFn: intervalFn, retryFn: retryFn, retryGapFn: retryGapFn, dataDirFn: dataDirFn,
	}
}

// Enqueue 任务入队(已写 jobs 表)。
func (w *Worker) Enqueue(jobID int64) { w.queue <- jobID }

// Run 主循环。
func (w *Worker) Run() {
	first := true
	for jobID := range w.queue {
		if !first && w.intervalFn() > 0 {
			time.Sleep(time.Duration(w.intervalFn()) * time.Second)
		}
		first = false
		w.execute(jobID)
	}
}

func (w *Worker) execute(jobID int64) {
	j, err := w.jobByID(jobID)
	if err != nil {
		return
	}
	w.store.UpdateJob(jobID, "running", "", 0)

	var p RegisterParams
	json.Unmarshal([]byte(j.Params), &p)
	if !p.AcceptTos {
		w.store.UpdateJob(jobID, "failed", "未接受 TOS", 0)
		return
	}

	name := p.Name
	if name == "" {
		name = fmt.Sprintf("usque-admin-%d", time.Now().UnixNano()%1e6)
	}

	retries := w.retryFn()
	var lastErr string
	for attempt := 0; attempt <= retries; attempt++ {
		if attempt > 0 {
			time.Sleep(time.Duration(w.retryGapFn()) * time.Second)
		}
		configPath := filepath.Join(w.dataDirFn(), "configs", fmt.Sprintf("%d-%d.json", time.Now().UnixNano(), jobID))
		ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
		out, err := w.manager.RegisterCommand(ctx, name, p.Locale, p.Model, p.JWT, configPath, true)
		cancel()

		if err == nil {
			profileID, perr := w.finalize(jobID, name, configPath)
			if perr == nil {
				w.store.UpdateJob(jobID, "success", fmt.Sprintf("注册成功:%s", configPath), profileID)
				return
			}
			lastErr = perr.Error()
		} else {
			lastErr = fmt.Sprintf("usque register 失败: %v;输出: %s", err, tail(string(out), 500))
		}
		log.Printf("[jobs] 注册任务 %d 第 %d 次尝试失败: %s", jobID, attempt+1, lastErr)
	}
	w.store.UpdateJob(jobID, "failed", lastErr, 0)
}

// finalize 校验配置文件生成、提取 IPv4/IPv6 入 profiles 表。
func (w *Worker) finalize(jobID int64, name, configPath string) (int64, error) {
	data, err := os.ReadFile(configPath)
	if err != nil {
		return 0, fmt.Errorf("配置文件未生成: %w", err)
	}
	var cfg usqueConfigFile
	if err := json.Unmarshal(data, &cfg); err != nil {
		return 0, fmt.Errorf("配置文件解析失败: %w", err)
	}
	os.Chmod(configPath, 0o600)
	return w.store.CreateProfile(name, configPath, cfg.IPv4, cfg.IPv6, "socks")
}

func (w *Worker) jobByID(id int64) (*store.Job, error) {
	// 复用 JobsByBatch 不合适,这里直接按 id 查:借助批量接口取全部再筛不优雅,
	// 通过 settings 之外的最小查询实现。
	return w.store.GetJob(id)
}

func tail(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[len(s)-n:]
}
