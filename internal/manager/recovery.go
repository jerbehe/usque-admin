package manager

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"usque-admin/internal/store"
)

// Recover 启动时的接管与清理(设计文档 §4.1):
//  1. 表内接管:running 记录三重校验(PID 存活 + argv 比对 + starttime),通过续管;
//     不通过删除记录释放端口;auto_restart=on 时删除后立即拉起并沿用原端口;
//  2. 孤儿扫描:遍历 /proc 收编表外遗留进程(usque 路径匹配 + config 在数据目录)。
//
// 返回:发现的悬空(无法对应 profile)usque 进程列表,供前端提示收编/停止。
type OrphanProc struct {
	Pid     int      `json:"pid"`
	Cmdline []string `json:"cmdline"`
}

func (m *Manager) Recover(dataDir string, autoRestart bool) []OrphanProc {
	instances, err := m.store.ListInstances()
	if err != nil {
		return nil
	}
	bin := m.Bin()
	binAbs, _ := filepath.Abs(bin)
	configsDir, _ := filepath.Abs(filepath.Join(dataDir, "configs"))

	for _, inst := range instances {
		if inst.Status != "running" && inst.Status != "starting" {
			continue
		}
		ok := m.verifyInstance(inst, binAbs)
		if ok {
			m.AttachProc(inst, inst.Pid)
			continue
		}
		// 校验不过:删记录释放端口;auto_restart 时沿用端口拉起
		port := inst.Port
		profileID := inst.ProfileID
		_ = m.store.DeleteInstance(inst.ID)
		m.Mu.Lock()
		delete(m.Procs, inst.ID)
		delete(m.Logs, inst.ID)
		m.Mu.Unlock()
		if autoRestart {
			if p, err := m.store.GetProfile(profileID); err == nil {
				var ex ExtraArgs
				json.Unmarshal([]byte(inst.ExtraArgs), &ex)
				m.StartInstance(p, inst.Mode, inst.BindAddr, port, ex)
			}
		}
	}

	// 孤儿扫描(兜底)
	var orphans []OrphanProc
	known := map[int]bool{} // 已接管的 pid
	if instances, err := m.store.ListInstances(); err == nil {
		for _, i := range instances {
			if i.Pid > 0 {
				known[i.Pid] = true
			}
		}
	}
	entries, _ := os.ReadDir("/proc")
	for _, e := range entries {
		if !isDigits(e.Name()) {
			continue
		}
		pid := atoiSafe(e.Name())
		if pid <= 1 || known[pid] {
			continue
		}
		argv, err := ProcCmdline(pid)
		if err != nil || len(argv) == 0 {
			continue
		}
		exeAbs, _ := filepath.Abs(argv[0])
		if exeAbs != binAbs && argv[0] != bin {
			continue
		}
		// 找 --config 参数
		cfgPath := ""
		for i := 1; i < len(argv)-1; i++ {
			if argv[i] == "--config" || argv[i] == "-c" {
				cfgPath = argv[i+1]
				break
			}
		}
		if cfgPath == "" {
			continue
		}
		cfgAbs, _ := filepath.Abs(cfgPath)
		if !strings.HasPrefix(cfgAbs, configsDir+string(filepath.Separator)) {
			continue // 数据目录外的不收编(用户自管)
		}
		// 能对上 profiles 表则反向创建 instance 记录接管
		if adopted := m.adoptOrphan(pid, argv, cfgAbs); !adopted {
			orphans = append(orphans, OrphanProc{Pid: pid, Cmdline: argv})
		}
	}
	return orphans
}

// verifyInstance 三重校验。
func (m *Manager) verifyInstance(inst *store.Instance, binAbs string) bool {
	if inst.Pid <= 0 || !pidAlive(inst.Pid) {
		return false
	}
	argv, err := ProcCmdline(inst.Pid)
	if err != nil || len(argv) < 2 {
		return false
	}
	var want []string
	json.Unmarshal([]byte(inst.Argv), &want)
	if len(want) == 0 || len(argv) != len(want) {
		return false
	}
	for i := range argv {
		a, w := argv[i], want[i]
		if i == 0 {
			aAbs, _ := filepath.Abs(a)
			if aAbs != binAbs && a != w {
				return false
			}
			continue
		}
		if a != w {
			return false
		}
	}
	st, err := ProcStarttime(inst.Pid)
	if err != nil || (inst.PidStarttime != "" && st != inst.PidStarttime) {
		return false
	}
	return true
}

// adoptOrphan 反向创建 instance 记录接管;返回是否收编成功。
func (m *Manager) adoptOrphan(pid int, argv []string, cfgAbs string) bool {
	profiles, err := m.store.ListProfiles()
	if err != nil {
		return false
	}
	var profile *store.Profile
	for _, p := range profiles {
		pa, _ := filepath.Abs(p.ConfigPath)
		if pa == cfgAbs {
			profile = p
			break
		}
	}
	if profile == nil {
		return false
	}
	// 从 argv 提取 mode/bind/port
	sub := ""
	if len(argv) > 1 {
		sub = argv[1]
	}
	mode := "socks"
	if sub == "httpproxy" {
		mode = "http"
	}
	bind := "0.0.0.0"
	port := 0
	for i := 2; i < len(argv)-1; i++ {
		switch argv[i] {
		case "-b":
			bind = argv[i+1]
		case "-p":
			port = atoiSafe(argv[i+1])
		}
	}
	if port == 0 {
		return false
	}
	// 已有记录则跳过
	if old, err := m.store.GetInstanceByProfile(profile.ID); err == nil && old != nil {
		if old.Port == port {
			m.AttachProc(old, pid)
			return true
		}
		return false
	}
	starttime, _ := ProcStarttime(pid)
	inst := &store.Instance{
		ProfileID: profile.ID, Mode: mode, BindAddr: bind, Port: port,
		Argv: mustJSON(argv), PidStarttime: starttime, Status: "running", Pid: pid,
	}
	id, err := m.store.CreateInstance(inst)
	if err != nil {
		return false
	}
	inst.ID = id
	m.AttachProc(inst, pid)
	return true
}

func mustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func atoiSafe(s string) int {
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0
		}
		n = n*10 + int(c-'0')
	}
	return n
}

var _ = fmt.Sprintf
