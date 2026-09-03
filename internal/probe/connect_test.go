package probe

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	"usque-admin/internal/store"
)

// newTestInstance 建库并创建一条 running 实例,返回实例与其重启仿真器。
// 仿真器模拟 manager.StartInstance 的删旧建新(ID 变化)语义。
func newTestInstance(t *testing.T, extraArgs string, status string) (*store.Store, *store.Instance, func(endpoint string, port int) (*store.Instance, error)) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "db.sqlite"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	if err := st.EnsureDefaults(); err != nil {
		t.Fatalf("defaults: %v", err)
	}
	pid, err := st.CreateProfile("p1", filepath.Join(t.TempDir(), "cfg.json"), "172.16.0.2", "", "socks")
	if err != nil {
		t.Fatalf("create profile: %v", err)
	}
	id, err := st.CreateInstance(&store.Instance{
		ProfileID: pid, Mode: "socks", BindAddr: "0.0.0.0", Port: 20001,
		ExtraArgs: extraArgs, Status: status,
	})
	if err != nil {
		t.Fatalf("create instance: %v", err)
	}
	inst, err := st.GetInstance(id)
	if err != nil {
		t.Fatalf("get instance: %v", err)
	}
	restart := func(endpoint string, port int) (*store.Instance, error) {
		old, err := st.GetInstanceByProfile(pid)
		if err != nil {
			return nil, err
		}
		if err := st.DeleteInstance(old.ID); err != nil {
			return nil, err
		}
		nid, err := st.CreateInstance(&store.Instance{
			ProfileID: pid, Mode: old.Mode, BindAddr: old.BindAddr, Port: old.Port,
			ExtraArgs: old.ExtraArgs, Status: status,
		})
		if err != nil {
			return nil, err
		}
		return st.GetInstance(nid)
	}
	return st, inst, restart
}

// withProbeFn 替换探测实现,结束自动还原。
func withProbeFn(t *testing.T, fn func(mode, bind string, port int, timeout time.Duration) (*Result, error)) {
	t.Helper()
	orig := probeFn
	probeFn = fn
	t.Cleanup(func() { probeFn = orig })
}

func TestEnsureConnected_SuccessOnSecondCombo(t *testing.T) {
	// 初始组合("9.9.9.9",700)探测失败,重启到第一个列表组合后连通
	st, inst, restart := newTestInstance(t, `{"endpoint":"9.9.9.9","connect_port":700}`, "running")
	calls := 0
	withProbeFn(t, func(mode, bind string, port int, timeout time.Duration) (*Result, error) {
		calls++
		if calls == 1 {
			return nil, errors.New("tunnel down")
		}
		return &Result{EgressIP: "1.2.3.4", Colo: "LAX"}, nil
	})

	var restarts []combo
	conn := NewConnector(st,
		func() bool { return true },
		func() []string { return []string{"162.159.192.0", "162.159.193.0"} },
		func() []int { return []int{8443, 443} },
		func(i *store.Instance, ep string, p int) (*store.Instance, error) {
			restarts = append(restarts, combo{ep, p})
			return restart(ep, p)
		})

	final, ok := conn.EnsureConnected(inst)
	if !ok {
		t.Fatal("expected connected")
	}
	if len(restarts) != 1 || restarts[0].endpoint != "162.159.192.0" || restarts[0].port != 8443 {
		t.Fatalf("unexpected restarts: %+v", restarts)
	}
	if final.ConnectState != "ok 162.159.192.0:8443" {
		t.Fatalf("connect_state = %q", final.ConnectState)
	}
	if final.EgressIP != "1.2.3.4" || final.EgressColo != "LAX" {
		t.Fatalf("egress not recorded: %q/%q", final.EgressIP, final.EgressColo)
	}
}

func TestEnsureConnected_OrderAndExhausted(t *testing.T) {
	// 期望顺序:初始组合(已在跑,不计重启)→ 单 IP 内层遍历全部端口 → 换下一 IP;
	// 非法端点条目跳过;全部失败置 failed。
	st, inst, restart := newTestInstance(t, `{"endpoint":"","connect_port":0}`, "running")
	withProbeFn(t, func(mode, bind string, port int, timeout time.Duration) (*Result, error) {
		return nil, errors.New("unreachable")
	})

	var restarts []combo
	conn := NewConnector(st,
		func() bool { return true },
		func() []string { return []string{"162.159.192.0", "not-an-ip", "162.159.193.0"} },
		func() []int { return []int{8443, 443} },
		func(i *store.Instance, ep string, p int) (*store.Instance, error) {
			restarts = append(restarts, combo{ep, p})
			return restart(ep, p)
		})

	final, ok := conn.EnsureConnected(inst)
	if ok {
		t.Fatal("expected exhausted")
	}
	want := []combo{
		{"162.159.192.0", 8443}, {"162.159.192.0", 443},
		{"162.159.193.0", 8443}, {"162.159.193.0", 443},
	}
	if len(restarts) != len(want) {
		t.Fatalf("restarts = %+v, want %+v", restarts, want)
	}
	for i := range want {
		if restarts[i] != want[i] {
			t.Fatalf("restarts[%d] = %+v, want %+v", i, restarts[i], want[i])
		}
	}
	if final.ConnectState != "failed" {
		t.Fatalf("connect_state = %q, want failed", final.ConnectState)
	}
}

func TestEnsureConnected_AbortOnUserStop(t *testing.T) {
	// 第一次重启后实例被用户停止(status=stopped)→ 遍历立即中止,不再继续换组合
	st, inst, restart := newTestInstance(t, `{}`, "running")
	withProbeFn(t, func(mode, bind string, port int, timeout time.Duration) (*Result, error) {
		return nil, errors.New("unreachable")
	})

	stoppedAfterFirst := false
	restarts := 0
	conn := NewConnector(st,
		func() bool { return true },
		func() []string { return []string{"162.159.192.0", "162.159.193.0"} },
		func() []int { return []int{8443} },
		func(i *store.Instance, ep string, p int) (*store.Instance, error) {
			restarts++
			if restarts == 1 {
				stoppedAfterFirst = true
			}
			inst, err := restart(ep, p)
			if err != nil {
				return nil, err
			}
			if stoppedAfterFirst {
				st.UpdateInstanceStatus(inst.ID, "stopped", 0, "") // 模拟用户停止
			}
			return inst, nil
		})

	final, ok := conn.EnsureConnected(inst)
	if ok {
		t.Fatal("expected abort")
	}
	if restarts != 1 {
		t.Fatalf("restarts = %d, want 1 (aborted after user stop)", restarts)
	}
	if final == nil {
		t.Fatal("nil instance")
	}
}
