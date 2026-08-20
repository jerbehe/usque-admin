package manager

import (
	"fmt"
	"net"
)

// PortAllocator 端口池分配:DB 排除 + 内核 net.Listen 试探 + DB 唯一约束兜底。
type PortAllocator struct {
	Min, Max int
	used     func() (map[int]bool, error) // 返回 DB 已占用端口
}

func NewPortAllocator(min, max int, usedFn func() (map[int]bool, error)) *PortAllocator {
	return &PortAllocator{Min: min, Max: max, used: usedFn}
}

func portFree(port int) bool {
	l, err := net.Listen("tcp", fmt.Sprintf(":%d", port))
	if err != nil {
		return false
	}
	l.Close()
	return true
}

// Allocate 返回池内一个空闲端口(内核试探通过且 DB 未占用)。
// 并发安全由 CreateInstance 的 UNIQUE 约束兜底:落库冲突即重试。
func (a *PortAllocator) Allocate() (int, error) {
	used, err := a.used()
	if err != nil {
		return 0, err
	}
	for p := a.Min; p <= a.Max; p++ {
		if used[p] {
			continue
		}
		if portFree(p) {
			return p, nil
		}
	}
	return 0, fmt.Errorf("端口池 [%d,%d] 已耗尽或均被系统占用", a.Min, a.Max)
}

// CheckManual 手动指定端口的校验:必须在池内、DB 未占用、内核空闲。
func (a *PortAllocator) CheckManual(port int) error {
	if port < a.Min || port > a.Max {
		return fmt.Errorf("端口 %d 不在端口池 [%d,%d] 范围内", port, a.Min, a.Max)
	}
	used, err := a.used()
	if err != nil {
		return err
	}
	if used[port] {
		return fmt.Errorf("端口 %d 已被其他实例占用", port)
	}
	if !portFree(port) {
		return fmt.Errorf("端口 %d 已被系统其他进程占用", port)
	}
	return nil
}
