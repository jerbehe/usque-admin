// Package manager 是核心:usque 子进程生命周期管理、日志环、恢复接管。
package manager

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"usque-admin/internal/store"
)

// trackedProc 内存中的进程句柄。
type trackedProc struct {
	cmd        *exec.Cmd
	pid        int
	started    time.Time
	waited     chan struct{} // Wait goroutine 结束信号
	tempConfig string        // 端点覆盖用的临时配置(进程退出后删除)
}

// Manager 进程管理器。
type Manager struct {
	Mu    sync.RWMutex
	Procs map[int64]*trackedProc // instanceID -> proc
	Logs  map[int64]*LogRing

	store *store.Store
	binFn func() string // usque 二进制路径(读设置,可热更)

	stopCh chan struct{} // 服务关闭信号(stop 策略用)
	wg     sync.WaitGroup
}

func New(st *store.Store, binFn func() string) *Manager {
	return &Manager{
		Procs:  map[int64]*trackedProc{},
		Logs:   map[int64]*LogRing{},
		store:  st,
		binFn:  binFn,
		stopCh: make(chan struct{}),
	}
}

// Bin usque 二进制路径。
func (m *Manager) Bin() string { return m.binFn() }

// ExtraArgs 启动实例的高级参数(设计文档 FR-4.3),映射为 CLI flag。
type ExtraArgs struct {
	IPv6        bool   `json:"ipv6,omitempty"`
	Keepalive   string `json:"keepalive,omitempty"`    // 如 "30s"
	ConnectPort int    `json:"connect_port,omitempty"` // 去重换端点用
	Endpoint    string `json:"endpoint,omitempty"`     // 覆盖 endpoint IP(写临时 config)
	MTU         int    `json:"mtu,omitempty"`
	Username    string `json:"username,omitempty"`
	Password    string `json:"password,omitempty"`
}

// BuildArgv 拼装实例完整命令行(接管校验指纹)。
func BuildArgv(bin, sub, configPath, bind string, port int, ex ExtraArgs) []string {
	argv := []string{bin, sub, "--config", configPath, "-b", bind, "-p", strconv.Itoa(port)}
	if ex.IPv6 {
		argv = append(argv, "-6")
	}
	if ex.Keepalive != "" {
		argv = append(argv, "-k", ex.Keepalive)
	}
	if ex.ConnectPort > 0 {
		argv = append(argv, "-P", strconv.Itoa(ex.ConnectPort))
	}
	if ex.MTU > 0 {
		argv = append(argv, "-m", strconv.Itoa(ex.MTU))
	}
	if ex.Username != "" {
		argv = append(argv, "-u", ex.Username)
	}
	if ex.Password != "" {
		argv = append(argv, "-w", ex.Password)
	}
	return argv
}

// endpointOverlay 为指定端点生成临时配置:复制原配置并覆盖 endpoint_v4/v6。
// 文件固定为 configs/ephemeral/<profileID>.json(重复启动覆盖),进程退出后由 waitProc 删除。
func (m *Manager) endpointOverlay(profile *store.Profile, endpoint string) (string, error) {
	ip := net.ParseIP(endpoint)
	if ip == nil {
		return "", fmt.Errorf("无效端点 IP: %s", endpoint)
	}
	data, err := os.ReadFile(profile.ConfigPath)
	if err != nil {
		return "", fmt.Errorf("读取配置失败: %w", err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(data, &cfg); err != nil {
		return "", fmt.Errorf("解析配置失败: %w", err)
	}
	if ip.To4() != nil {
		cfg["endpoint_v4"] = endpoint
	} else {
		cfg["endpoint_v6"] = endpoint
	}
	out, err := json.Marshal(cfg)
	if err != nil {
		return "", err
	}
	dataDir := "./data"
	if v, err := m.store.GetSetting("data_dir"); err == nil && v != "" {
		dataDir = v
	}
	dir := filepath.Join(dataDir, "configs", "ephemeral")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	p := filepath.Join(dir, fmt.Sprintf("%d.json", profile.ID))
	if err := os.WriteFile(p, out, 0o600); err != nil {
		return "", err
	}
	return p, nil
}

// StartInstance 拉起一个 usque 实例子进程并落库。
// 调用方保证:端口已校验/分配,profile 存在且无运行实例。
func (m *Manager) StartInstance(profile *store.Profile, mode, bind string, port int, ex ExtraArgs) (*store.Instance, error) {
	// 一个配置同一时间最多 1 个实例
	if old, err := m.store.GetInstanceByProfile(profile.ID); err == nil && old != nil &&
		(old.Status == "running" || old.Status == "starting") {
		return nil, fmt.Errorf("该配置已有运行中实例(端口 %d),请先停止", old.Port)
	} else if err == nil && old != nil {
		// 残留 exited/stopped 记录:沿用其端口记录,先删再建,避免端口唯一冲突
		_ = m.store.DeleteInstance(old.ID)
	}

	sub := "socks"
	if mode == "http" {
		sub = "httpproxy"
	}
	extraJSON, _ := json.Marshal(ex)
	// 指定端点:生成临时配置覆盖 endpoint_v4/v6(FR-4.3 endpoint)
	configPath := profile.ConfigPath
	var tempConfig string
	if ex.Endpoint != "" {
		p, oerr := m.endpointOverlay(profile, ex.Endpoint)
		if oerr != nil {
			return nil, oerr
		}
		tempConfig = p
		configPath = p
	}
	argv := BuildArgv(m.Bin(), sub, configPath, bind, port, ex)

	in := &store.Instance{
		ProfileID: profile.ID, Mode: mode, BindAddr: bind, Port: port,
		ExtraArgs: string(extraJSON), Status: "starting",
	}
	id, err := m.store.CreateInstance(in)
	if err != nil {
		return nil, fmt.Errorf("创建实例记录失败(端口冲突?):%w", err)
	}
	in.ID = id

	ring := NewLogRing(1000)
	m.Mu.Lock()
	m.Logs[id] = ring
	m.Mu.Unlock()

	cmd := exec.Command(argv[0], argv[1:]...)
	// Setsid:脱离父进程组,管理服务重启不杀隧道(NFR-1)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	cmd.Stdout = ring
	cmd.Stderr = ring
	if err := cmd.Start(); err != nil {
		m.store.UpdateInstanceStatus(id, "exited", 0, "启动失败: "+err.Error())
		return nil, fmt.Errorf("启动 usque 失败: %w", err)
	}

	starttime, _ := ProcStarttime(cmd.Process.Pid)
	m.store.UpdateInstanceProc(id, "starting", cmd.Process.Pid, argv, starttime)

	tp := &trackedProc{cmd: cmd, pid: cmd.Process.Pid, started: time.Now(), waited: make(chan struct{}), tempConfig: tempConfig}
	m.Mu.Lock()
	m.Procs[id] = tp
	m.Mu.Unlock()

	m.wg.Add(1)
	go m.waitProc(id, tp)
	return in, nil
}

// waitProc Wait goroutine:2s 存活检查 starting→running;退出更新 status/last_exit。
func (m *Manager) waitProc(id int64, tp *trackedProc) {
	defer m.wg.Done()
	defer func() {
		if tp.tempConfig != "" {
			os.Remove(tp.tempConfig) // 端点覆盖的临时配置随进程退出清理
		}
	}()

	done := make(chan error, 1)
	go func() { done <- tp.cmd.Wait() }()

	var waitErr error
	exitedEarly := false
	select {
	case <-time.After(2 * time.Second):
		m.store.UpdateInstanceStatus(id, "running", tp.pid, "")
		waitErr = <-done
	case waitErr = <-done:
		exitedEarly = true // 2s 内退出,保持 exited,不置 running
	}
	close(tp.waited)

	lastExit := ""
	if waitErr != nil {
		if exitErr, ok := waitErr.(*exec.ExitError); ok {
			lastExit = fmt.Sprintf("exit code %d", exitErr.ExitCode())
		} else {
			lastExit = waitErr.Error()
		}
	}
	if !exitedEarly {
		if cur, err := m.store.GetInstance(id); err == nil && cur != nil && cur.LastExit != "" {
			lastExit = cur.LastExit + "; " + lastExit
		}
		m.store.UpdateInstanceStatus(id, "exited", 0, lastExit)
	} else {
		m.store.UpdateInstanceStatus(id, "exited", 0, lastExit)
	}
	m.Mu.Lock()
	delete(m.Procs, id)
	m.Mu.Unlock()
}

// StopInstance 停止:SIGTERM → 3s → SIGKILL(FR-4.5)。
func (m *Manager) StopInstance(inst *store.Instance) error {
	m.Mu.RLock()
	tp := m.Procs[inst.ID]
	m.Mu.RUnlock()

	if tp == nil || tp.cmd.Process == nil {
		// 无句柄(如 exited 状态)仅更新状态
		m.store.UpdateInstanceStatus(inst.ID, "stopped", 0, inst.LastExit)
		return nil
	}
	if tp.pid > 0 {
		syscall.Kill(-tp.pid, syscall.SIGTERM) // 负 pid:杀整个会话组
		syscall.Kill(tp.pid, syscall.SIGTERM)
	}
	select {
	case <-tp.waited:
	case <-time.After(3 * time.Second):
		if tp.pid > 0 {
			syscall.Kill(-tp.pid, syscall.SIGKILL)
			syscall.Kill(tp.pid, syscall.SIGKILL)
		}
		select {
		case <-tp.waited:
		case <-time.After(2 * time.Second):
		}
	}
	m.store.UpdateInstanceStatus(inst.ID, "stopped", 0, inst.LastExit)
	return nil
}

// AttachProc 恢复接管:为已存活的进程重建内存句柄。
func (m *Manager) AttachProc(inst *store.Instance, pid int) {
	cmd := &exec.Cmd{Process: &os.Process{Pid: pid}} // 已有进程,仅作句柄载体
	ring := NewLogRing(1000)
	m.Mu.Lock()
	m.Logs[inst.ID] = ring
	m.Procs[inst.ID] = &trackedProc{cmd: cmd, pid: pid, started: time.Now(), waited: make(chan struct{})}
	m.Mu.Unlock()
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		// 对已接管进程持续监测存活(poll /proc)
		for {
			time.Sleep(2 * time.Second)
			if !pidAlive(pid) {
				m.store.UpdateInstanceStatus(inst.ID, "exited", 0, "进程已退出(接管监测)")
				break
			}
		}
		m.Mu.Lock()
		delete(m.Procs, inst.ID)
		m.Mu.Unlock()
	}()
}

// StopAll shutdown_policy=stop 时:并行停止全部托管子进程。
func (m *Manager) StopAll(timeout time.Duration) {
	m.Mu.RLock()
	ids := make([]int64, 0, len(m.Procs))
	for id := range m.Procs {
		ids = append(ids, id)
	}
	m.Mu.RUnlock()
	var wg sync.WaitGroup
	for _, id := range ids {
		inst, err := m.store.GetInstance(id)
		if err != nil {
			continue
		}
		wg.Add(1)
		go func(i *store.Instance) {
			defer wg.Done()
			m.StopInstance(i)
		}(inst)
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(timeout):
	}
}

// ShutdownSignal stop 策略的关闭信号。
func (m *Manager) ShutdownSignal() chan struct{} { return m.stopCh }

// RegisterCommand 执行一次注册子进程(同步,由 jobs worker 调用)。
// 关键细节:启动前确保目标配置路径不存在,否则 usque 交互询问覆盖导致挂死。
func (m *Manager) RegisterCommand(ctx context.Context, name, locale, model, jwt, configPath string, acceptTos bool) ([]byte, error) {
	if _, err := os.Stat(configPath); err == nil {
		if err := os.Remove(configPath); err != nil {
			return nil, fmt.Errorf("清理旧配置文件失败: %w", err)
		}
	}
	// 确保父目录存在
	if dir := filepath.Dir(configPath); dir != "" {
		os.MkdirAll(dir, 0o700)
	}
	args := []string{"register", "--config", configPath, "-n", name}
	if locale != "" {
		args = append(args, "-l", locale)
	}
	if model != "" {
		args = append(args, "-m", model)
	}
	if jwt != "" {
		args = append(args, "--jwt", jwt)
	}
	if acceptTos {
		args = append(args, "-a")
	}
	cmd := exec.CommandContext(ctx, m.Bin(), args...)
	// 注册阶段无 stdin,防交互挂死
	cmd.Stdin = nil
	out, err := cmd.CombinedOutput()
	if err == nil {
		os.Chmod(configPath, 0o600) // NFR-4
	}
	return out, err
}

// pidAlive PID 存活检测。
func pidAlive(pid int) bool {
	return syscall.Kill(pid, 0) == nil
}

// ProcStarttime 读 /proc/<pid>/stat 第 22 字段(starttime),防 PID 复用。
func ProcStarttime(pid int) (string, error) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return "", err
	}
	s := string(data)
	// 跳过 comm(可能含空格):从最后一个 ')' 后取
	if i := strings.LastIndex(s, ")"); i >= 0 {
		fields := strings.Fields(s[i+1:])
		// fields[0] = state(第3字段),starttime 为第22字段 → index 19
		if len(fields) >= 20 {
			return fields[19], nil
		}
	}
	return "", fmt.Errorf("stat 字段不足")
}

// ProcCmdline 读 /proc/<pid>/cmdline(NUL 分隔)。
func ProcCmdline(pid int) ([]string, error) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	if err != nil {
		return nil, err
	}
	parts := strings.Split(string(data), "\x00")
	var out []string
	for _, p := range parts {
		if p != "" {
			out = append(out, p)
		}
	}
	return out, nil
}
