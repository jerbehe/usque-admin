// usque-admin:usque 的 Web 管理系统(单二进制)。
package main

import (
	"encoding/json"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"github.com/gin-gonic/gin"

	"usque-admin/internal/api"
	"usque-admin/internal/jobs"
	"usque-admin/internal/manager"
	"usque-admin/internal/probe"
	"usque-admin/internal/store"
)

func main() {
	dataDir := envOr("USQUE_ADMIN_DATA", "./data")
	os.MkdirAll(filepath.Join(dataDir, "configs"), 0o700)
	os.MkdirAll(filepath.Join(dataDir, "logs"), 0o700)

	st, err := store.Open(filepath.Join(dataDir, "db.sqlite"))
	if err != nil {
		log.Fatalf("打开数据库失败: %v", err)
	}
	defer st.Close()
	if err := st.EnsureDefaults(); err != nil {
		log.Fatalf("初始化设置失败: %v", err)
	}
	// 环境变量覆盖数据目录设置
	st.SetSetting("data_dir", dataDir)

	settingInt := func(key, def string) int {
		v, err := st.GetSetting(key)
		if err != nil || v == "" {
			v = def
		}
		n, err := strconv.Atoi(v)
		if err != nil {
			n, _ = strconv.Atoi(def)
		}
		return n
	}
	binFn := func() string {
		v, _ := st.GetSetting("usque_bin")
		if v == "" {
			v = "usque"
		}
		return v
	}

	m := manager.New(st, binFn)
	worker := jobs.New(st, m,
		func() int { return settingInt("register_interval", "30") },
		func() int { return settingInt("register_retry", "2") },
		func() int { return settingInt("retry_interval", "30") },
		func() string { return dataDir },
	)

	dedupStop := make(chan struct{})
	deduper := probe.New(st,
		func() int { return settingInt("dedup_retry_max", "5") },
		func() int { return settingInt("dedup_exhaust_n", "3") },
		func() int { return settingInt("patrol_interval", "600") },
		func() []string {
			var eps []string
			v, _ := st.GetSetting("endpoints")
			json.Unmarshal([]byte(v), &eps)
			return eps
		},
		func() []int {
			var ps []int
			v, _ := st.GetSetting("connect_ports")
			json.Unmarshal([]byte(v), &ps)
			return ps
		},
		func(inst *store.Instance, connectPort int) error {
			p, err := st.GetProfile(inst.ProfileID)
			if err != nil {
				return err
			}
			if err := m.StopInstance(inst); err != nil {
				return err
			}
			var ex manager.ExtraArgs
			json.Unmarshal([]byte(inst.ExtraArgs), &ex)
			ex.ConnectPort = connectPort
			_, err = m.StartInstance(p, inst.Mode, inst.BindAddr, inst.Port, ex)
			return err
		},
	)

	settingStr := func(key, def string) string {
		if v, err := st.GetSetting(key); err == nil && v != "" {
			return v
		}
		return def
	}

	// 连通遍历器(FR:启动时端点×connect-port 遍历直至连通)
	connector := probe.NewConnector(st,
		func() bool { return settingStr("endpoint_traverse", "on") == "on" },
		func() []string {
			var eps []string
			v, _ := st.GetSetting("endpoints")
			json.Unmarshal([]byte(v), &eps)
			return eps
		},
		func() []int {
			var ps []int
			v, _ := st.GetSetting("connect_ports")
			json.Unmarshal([]byte(v), &ps)
			return ps
		},
		func(inst *store.Instance, endpoint string, connectPort int) (*store.Instance, error) {
			p, err := st.GetProfile(inst.ProfileID)
			if err != nil {
				return nil, err
			}
			if err := m.StopInstance(inst); err != nil {
				return nil, err
			}
			var ex manager.ExtraArgs
			json.Unmarshal([]byte(inst.ExtraArgs), &ex)
			ex.Endpoint = endpoint
			ex.ConnectPort = connectPort
			return m.StartInstance(p, inst.Mode, inst.BindAddr, inst.Port, ex)
		},
	)

	srv := api.New(st, m, worker, deduper, connector)

	// 恢复接管(NFR-1)
	autoRestart := false
	if v, _ := st.GetSetting("auto_restart"); v == "on" {
		autoRestart = true
	}
	orphans := m.Recover(dataDir, autoRestart)
	srv.SetOrphans(orphans)

	go worker.Run()
	go deduper.RunPatrol(dedupStop)

	// 关闭策略(T2.5.2)
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		sig := <-sigCh
		log.Printf("收到信号 %v,开始关闭", sig)
		policy, _ := st.GetSetting("shutdown_policy")
		close(dedupStop)
		if policy != "keep" {
			m.StopAll(8 * time.Second) // stop:全停后退出
		}
		os.Exit(0)
	}()

	gin.SetMode(gin.ReleaseMode)
	addr, _ := st.GetSetting("listen_addr")
	if v := os.Getenv("USQUE_ADMIN_LISTEN"); v != "" {
		addr = v
	}
	if addr == "" {
		addr = "127.0.0.1:8080"
	}
	log.Printf("usque-admin 启动: http://%s (usque: %s, 数据目录: %s)", addr, binFn(), dataDir)
	if err := http.ListenAndServe(addr, srv.Router()); err != nil {
		log.Fatalf("HTTP 服务失败: %v", err)
	}
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}
