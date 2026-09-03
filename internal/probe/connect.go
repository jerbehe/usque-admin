// 连通遍历器:启动实例后按 端点IP × connect-port 组合重试,直到隧道真正连通(FR:连通遍历)。
// 说明:usque 本体只连配置钉死的单个端点,连不上即失败,组合遍历只能由管理层编排——
// 每个组合 = 停止 → 覆盖 endpoint_v4/v6 + connect-port 重启 → 经代理探测验证。
package probe

import (
	"encoding/json"
	"net"
	"strconv"
	"time"

	"usque-admin/internal/store"
)

// 组合尝试参数:单组合等待进程就绪 / 探测超时。
const (
	awaitReadyTimeout = 6 * time.Second  // starting→running(管理器 2s 存活判定)或提前退出
	probeTimeout      = 10 * time.Second // 正常连通下 trace 通常 <3s,死端点尽快判负
	awaitPollInterval = 500 * time.Millisecond
)

// exArgs 只取遍历需要的 ExtraArgs 字段(避免依赖 manager 包)。
type exArgs struct {
	Endpoint    string `json:"endpoint"`
	ConnectPort int    `json:"connect_port"`
}

// probeFn 供测试替换探测实现。
var probeFn = ProbeWithTimeout

type combo struct {
	endpoint string // 空 = usque 配置自带端点
	port     int    // 0 = usque 配置默认 connect-port
}

// Connector 出口连通遍历器。
type Connector struct {
	store *store.Store
	// 设置读取
	enabledFn   func() bool
	endpointsFn func() []string
	portsFn     func() []int
	// 回调:停止当前实例并以指定 endpoint/connect-port 重启,返回新实例记录
	// (StartInstance 删旧建新,ID 会变化,调用方以返回值为准)。
	restartFn func(inst *store.Instance, endpoint string, connectPort int) (*store.Instance, error)
}

func NewConnector(st *store.Store, enabledFn func() bool,
	endpointsFn func() []string, portsFn func() []int,
	restartFn func(inst *store.Instance, endpoint string, connectPort int) (*store.Instance, error)) *Connector {
	return &Connector{store: st, enabledFn: enabledFn, endpointsFn: endpointsFn, portsFn: portsFn, restartFn: restartFn}
}

// Enabled 连通遍历开关(设置 endpoint_traverse)。
func (c *Connector) Enabled() bool { return c.enabledFn() }

// EnsureConnected 遍历端点组合直到连通。第 0 组合为实例当前自带的
// endpoint/connect-port(即用户启动弹窗所选/usque 默认),不通后按设置的
// 端点列表外层、connect-port 列表内层逐组重试——单 IP 端口全败才换下一 IP。
// 返回最终实例记录(重启后 ID 变化,已重取)与是否连通;穷尽置 connect_state=failed。
func (c *Connector) EnsureConnected(initial *store.Instance) (*store.Instance, bool) {
	inst := initial
	var ex exArgs
	_ = json.Unmarshal([]byte(initial.ExtraArgs), &ex)

	combos := []combo{{ex.Endpoint, ex.ConnectPort}}
	for _, ip := range c.endpointsFn() {
		if net.ParseIP(ip) == nil {
			continue // 跳过非法项,避免整轮遍历被单条坏配置打断
		}
		for _, p := range c.portsFn() {
			if ip == ex.Endpoint && p == ex.ConnectPort {
				continue // 第 0 组合已含
			}
			combos = append(combos, combo{ip, p})
		}
	}

	for i, cm := range combos {
		if i > 0 {
			// 用户已手动停止则放弃遍历(stopped 只由停止接口写入,进程自亡是 exited)
			if cur, err := c.store.GetInstanceByProfile(inst.ProfileID); err != nil || cur == nil || cur.Status == "stopped" {
				return inst, false
			}
			next, err := c.restartFn(inst, cm.endpoint, cm.port)
			if err != nil {
				continue
			}
			inst = next
		}
		c.store.UpdateInstanceConnectState(inst.ID, "trying "+comboLabel(cm))
		if c.awaitAndProbe(inst, cm) {
			// 状态/出口写在库,重取最新快照返回
			if cur, err := c.store.GetInstanceByProfile(inst.ProfileID); err == nil {
				return cur, true
			}
			return inst, true
		}
	}
	if cur, err := c.store.GetInstanceByProfile(inst.ProfileID); err == nil {
		inst = cur
	}
	c.store.UpdateInstanceConnectState(inst.ID, "failed")
	if cur, err := c.store.GetInstanceByProfile(inst.ProfileID); err == nil {
		return cur, false
	}
	return inst, false
}

// awaitAndProbe 等当前实例进程就绪后经代理探测;连通则顺带记录出口。
func (c *Connector) awaitAndProbe(inst *store.Instance, cm combo) bool {
	deadline := time.Now().Add(awaitReadyTimeout)
	for {
		cur, err := c.store.GetInstanceByProfile(inst.ProfileID)
		if err != nil || cur == nil {
			return false
		}
		if cur.Status == "running" {
			inst = cur
			break
		}
		if cur.Status == "exited" || cur.Status == "stopped" {
			return false
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(awaitPollInterval)
	}
	res, err := probeFn(inst.Mode, inst.BindAddr, inst.Port, probeTimeout)
	if err != nil {
		return false
	}
	c.store.UpdateInstanceConnectState(inst.ID, "ok "+comboLabel(cm))
	c.store.UpdateInstanceEgress(inst.ID, res.EgressIP, res.Colo, inst.EgressDup, inst.DedupState)
	return true
}

// comboLabel 组合展示名;空端点/零端口表示沿用 usque 配置默认。
func comboLabel(cm combo) string {
	switch {
	case cm.endpoint == "" && cm.port == 0:
		return "默认"
	case cm.endpoint == "":
		return "默认:" + strconv.Itoa(cm.port)
	case cm.port == 0:
		return cm.endpoint + ":默认"
	default:
		return net.JoinHostPort(cm.endpoint, strconv.Itoa(cm.port))
	}
}
