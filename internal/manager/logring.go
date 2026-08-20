package manager

import (
	"sync"
	"time"
)

// LogRing 每实例固定容量环形日志(默认 1000 行),支持 SSE 订阅。
type LogRing struct {
	mu       sync.Mutex
	lines    []string
	capacity int
	next     int // 下一条写入下标
	version  int
	subs     map[chan string]struct{}
}

func NewLogRing(capacity int) *LogRing {
	if capacity <= 0 {
		capacity = 1000
	}
	r := &LogRing{capacity: capacity}
	r.lines = make([]string, 0, capacity)
	r.subs = make(map[chan string]struct{})
	return r
}

func (r *LogRing) Write(p []byte) (int, error) {
	// stdout 按行拆分入环
	buf := append([]byte(nil), p...)
	start := 0
	for i := 0; i < len(buf); i++ {
		if buf[i] == '\n' {
			r.push(string(buf[start:i]))
			start = i + 1
		}
	}
	if start < len(buf) {
		r.push(string(buf[start:]))
	}
	return len(p), nil
}

func (r *LogRing) push(line string) {
	line = time.Now().Format("15:04:05 ") + line
	r.mu.Lock()
	if len(r.lines) < r.capacity {
		r.lines = append(r.lines, line)
	} else {
		r.lines[r.next] = line
		r.next = (r.next + 1) % r.capacity
	}
	r.version++
	for ch := range r.subs {
		select {
		case ch <- line:
		default: // 慢消费者丢弃,不断链
		}
	}
	r.mu.Unlock()
}

// Snapshot 返回按时间序的全部日志。
func (r *LogRing) Snapshot() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.lines) < r.capacity {
		return append([]string(nil), r.lines...)
	}
	out := make([]string, 0, r.capacity)
	out = append(out, r.lines[r.next:]...)
	out = append(out, r.lines[:r.next]...)
	return out
}

func (r *LogRing) Subscribe() chan string {
	ch := make(chan string, 64)
	r.mu.Lock()
	r.subs[ch] = struct{}{}
	r.mu.Unlock()
	return ch
}

func (r *LogRing) Unsubscribe(ch chan string) {
	r.mu.Lock()
	delete(r.subs, ch)
	r.mu.Unlock()
}

func (r *LogRing) Clear() {
	r.mu.Lock()
	r.lines = r.lines[:0]
	r.next = 0
	r.mu.Unlock()
}
