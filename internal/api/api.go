// Package api gin 路由、认证中间件与全部 REST handler。
package api

import (
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/gin-gonic/gin"
	"golang.org/x/crypto/bcrypt"

	"usque-admin/internal/cloudflare"
	"usque-admin/internal/jobs"
	"usque-admin/internal/manager"
	"usque-admin/internal/probe"
	"usque-admin/internal/store"
	"usque-admin/web"
)

// Server API 服务。
type Server struct {
	store     *store.Store
	manager   *manager.Manager
	worker    *jobs.Worker
	deduper   *probe.Deduper
	connector *probe.Connector
	orphans   []manager.OrphanProc
	orphMu    sync.RWMutex

	epProbes map[string]*probe.EndpointResult // endpoint IP -> 最近探测结果
	epMu     sync.Mutex

	sessions map[string]time.Time // token -> 过期时间
	sessMu   sync.Mutex
}

func New(st *store.Store, m *manager.Manager, w *jobs.Worker, d *probe.Deduper, conn *probe.Connector) *Server {
	return &Server{store: st, manager: m, worker: w, deduper: d, connector: conn, sessions: map[string]time.Time{}, epProbes: map[string]*probe.EndpointResult{}}
}

func (s *Server) SetOrphans(o []manager.OrphanProc) {
	s.orphMu.Lock()
	s.orphans = o
	s.orphMu.Unlock()
}

// ---------- 统一响应 ----------

func ok(c *gin.Context, data any) {
	c.JSON(http.StatusOK, gin.H{"code": 0, "msg": "", "data": data})
}

func fail(c *gin.Context, status int, msg string) {
	c.JSON(status, gin.H{"code": status, "msg": msg, "data": nil})
}

// ---------- 认证 ----------

func (s *Server) sessionTTL() time.Duration { return 24 * time.Hour }

func (s *Server) newSession() string {
	tok := fmt.Sprintf("%x", time.Now().UnixNano()) + fmt.Sprintf("%x", &s.sessions)
	s.sessMu.Lock()
	s.sessions[tok] = time.Now().Add(s.sessionTTL())
	s.sessMu.Unlock()
	return tok
}

func (s *Server) validSession(tok string) bool {
	s.sessMu.Lock()
	defer s.sessMu.Unlock()
	exp, ok := s.sessions[tok]
	if !ok {
		return false
	}
	if time.Now().After(exp) {
		delete(s.sessions, tok)
		return false
	}
	return true
}

func (s *Server) dropSession(tok string) {
	s.sessMu.Lock()
	delete(s.sessions, tok)
	s.sessMu.Unlock()
}

// AuthMiddleware cookie 鉴权。
func (s *Server) AuthMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		tok, err := c.Cookie("usque_session")
		if err != nil || !s.validSession(tok) {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"code": 401, "msg": "未登录或会话过期", "data": nil})
			return
		}
		c.Next()
	}
}

func (s *Server) handleLogin(c *gin.Context) {
	var body struct {
		Password string `json:"password"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || body.Password == "" {
		fail(c, 400, "参数错误")
		return
	}
	hash, _ := s.store.GetSetting("admin_password")
	if hash == "" {
		fail(c, 400, "管理员未初始化,请先设置密码")
		return
	}
	if bcrypt.CompareHashAndPassword([]byte(hash), []byte(body.Password)) != nil {
		fail(c, 401, "密码错误")
		return
	}
	c.SetCookie("usque_session", s.newSession(), int(s.sessionTTL().Seconds()), "/", "", false, true)
	ok(c, gin.H{"initialized": true})
}

func (s *Server) handleInitPassword(c *gin.Context) {
	hash, _ := s.store.GetSetting("admin_password")
	if hash != "" {
		// 已初始化:改密需旧密码
		var body struct{ Old, New string }
		if err := c.ShouldBindJSON(&body); err != nil || body.New == "" {
			fail(c, 400, "参数错误")
			return
		}
		if bcrypt.CompareHashAndPassword([]byte(hash), []byte(body.Old)) != nil {
			fail(c, 401, "旧密码错误")
			return
		}
		h, _ := bcrypt.GenerateFromPassword([]byte(body.New), bcrypt.DefaultCost)
		s.store.SetSetting("admin_password", string(h))
		ok(c, nil)
		return
	}
	var body struct{ Password string }
	if err := c.ShouldBindJSON(&body); err != nil || len(body.Password) < 6 {
		fail(c, 400, "密码至少 6 位")
		return
	}
	h, _ := bcrypt.GenerateFromPassword([]byte(body.Password), bcrypt.DefaultCost)
	s.store.SetSetting("admin_password", string(h))
	c.SetCookie("usque_session", s.newSession(), int(s.sessionTTL().Seconds()), "/", "", false, true)
	ok(c, nil)
}

func (s *Server) handleStatus(c *gin.Context) {
	hash, _ := s.store.GetSetting("admin_password")
	ok(c, gin.H{"initialized": hash != ""})
}

func (s *Server) handleLogout(c *gin.Context) {
	if tok, err := c.Cookie("usque_session"); err == nil {
		s.dropSession(tok)
	}
	c.SetCookie("usque_session", "", -1, "/", "", false, true)
	ok(c, nil)
}

// ---------- settings ----------

// sensitiveKeys 不通过 settings 接口返回/修改的键。
var sensitiveKeys = map[string]bool{"admin_password": true}

func (s *Server) handleGetSettings(c *gin.Context) {
	m, err := s.store.AllSettings()
	if err != nil {
		fail(c, 500, err.Error())
		return
	}
	for k := range sensitiveKeys {
		delete(m, k)
	}
	ok(c, m)
}

func (s *Server) handlePutSettings(c *gin.Context) {
	var body map[string]string
	if err := c.ShouldBindJSON(&body); err != nil {
		fail(c, 400, "参数错误")
		return
	}
	clean := map[string]string{}
	for k, v := range body {
		if !sensitiveKeys[k] {
			clean[k] = v
		}
	}
	if err := s.store.SetSettings(clean); err != nil {
		fail(c, 500, err.Error())
		return
	}
	ok(c, nil)
}

// ---------- profiles ----------

type profileView struct {
	store.Profile
	Instance *store.Instance `json:"instance"`
}

func (s *Server) profileViews() ([]profileView, error) {
	profiles, err := s.store.ListProfiles()
	if err != nil {
		return nil, err
	}
	instances, _ := s.store.ListInstances()
	byProfile := map[int64]*store.Instance{}
	for _, i := range instances {
		byProfile[i.ProfileID] = i
	}
	out := make([]profileView, 0, len(profiles))
	for _, p := range profiles {
		out = append(out, profileView{Profile: *p, Instance: byProfile[p.ID]})
	}
	return out, nil
}

func (s *Server) handleListProfiles(c *gin.Context) {
	views, err := s.profileViews()
	if err != nil {
		fail(c, 500, err.Error())
		return
	}
	ok(c, views)
}

// handleCreateProfiles 发起注册(单次/批量)。
func (s *Server) handleCreateProfiles(c *gin.Context) {
	var body struct {
		Count      int    `json:"count"`
		NamePrefix string `json:"name_prefix"`
		Locale     string `json:"locale"`
		Model      string `json:"model"`
		JWT        string `json:"jwt"`
		AcceptTos  bool   `json:"accept_tos"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		fail(c, 400, "参数错误")
		return
	}
	if !body.AcceptTos {
		fail(c, 400, "必须接受 Cloudflare TOS 才能注册")
		return
	}
	batchMax := 5
	if v, err := strconv.Atoi(settingOr(s.store, "batch_max", "5")); err == nil {
		batchMax = v
	}
	if body.Count < 1 {
		body.Count = 1
	}
	if body.Count > batchMax {
		fail(c, 400, fmt.Sprintf("批量注册上限 %d", batchMax))
		return
	}
	batchID := fmt.Sprintf("%d", time.Now().UnixNano())
	for i := 0; i < body.Count; i++ {
		name := body.NamePrefix
		if name == "" {
			name = fmt.Sprintf("device-%d-%d", time.Now().Unix(), i+1)
		} else if body.Count > 1 {
			name = fmt.Sprintf("%s-%d", body.NamePrefix, i+1)
		}
		params, _ := json.Marshal(jobs.RegisterParams{
			Name: name, Locale: body.Locale, Model: body.Model, JWT: body.JWT, AcceptTos: body.AcceptTos,
		})
		jobID, err := s.store.CreateJob(&store.Job{BatchID: batchID, Type: "register", Params: string(params)})
		if err != nil {
			fail(c, 500, err.Error())
			return
		}
		s.worker.Enqueue(jobID)
	}
	ok(c, gin.H{"batch_id": batchID, "count": body.Count})
}

// usqueFullConfig 完整配置(含敏感字段)。
type usqueFullConfig map[string]any

func readConfigFile(path string) (usqueFullConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var m usqueFullConfig
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, err
	}
	return m, nil
}

// maskToken AccessToken 脱敏。
func maskToken(tok string) string {
	if len(tok) <= 12 {
		return strings.Repeat("*", len(tok))
	}
	return tok[:6] + "..." + tok[len(tok)-4:]
}

func (s *Server) handleGetProfile(c *gin.Context) {
	id, _ := strconv.ParseInt(c.Param("id"), 10, 64)
	p, err := s.store.GetProfile(id)
	if err != nil {
		fail(c, 404, "配置不存在")
		return
	}
	inst, _ := s.store.GetInstanceByProfile(id)
	if c.Query("reveal") == "1" {
		cfg, err := readConfigFile(p.ConfigPath)
		if err != nil {
			fail(c, 500, "读取配置文件失败: "+err.Error())
			return
		}
		ok(c, gin.H{"profile": p, "instance": inst, "config": cfg})
		return
	}
	cfg, err := readConfigFile(p.ConfigPath)
	masked := usqueFullConfig{}
	if err == nil {
		for k, v := range cfg {
			if k == "access_token" || k == "private_key" {
				if str, ok2 := v.(string); ok2 {
					masked[k] = maskToken(str)
				} else {
					masked[k] = "***"
				}
			} else {
				masked[k] = v
			}
		}
	}
	ok(c, gin.H{"profile": p, "instance": inst, "config": masked, "config_masked": true})
}

func (s *Server) handleDeleteProfile(c *gin.Context) {
	id, _ := strconv.ParseInt(c.Param("id"), 10, 64)
	p, err := s.store.GetProfile(id)
	if err != nil {
		fail(c, 404, "配置不存在")
		return
	}
	if inst, _ := s.store.GetInstanceByProfile(id); inst != nil &&
		(inst.Status == "running" || inst.Status == "starting") {
		fail(c, 409, "实例运行中,请先停止再删除")
		return
	}
	if inst, _ := s.store.GetInstanceByProfile(id); inst != nil {
		s.store.DeleteInstance(inst.ID)
	}
	if err := s.store.DeleteProfile(id); err != nil {
		fail(c, 500, err.Error())
		return
	}
	os.Remove(p.ConfigPath) // 同时删除配置文件(FR-3.3)
	ok(c, nil)
}

func (s *Server) handleExportProfile(c *gin.Context) {
	id, _ := strconv.ParseInt(c.Param("id"), 10, 64)
	p, err := s.store.GetProfile(id)
	if err != nil {
		fail(c, 404, "配置不存在")
		return
	}
	c.FileAttachment(p.ConfigPath, fmt.Sprintf("usque-%d.json", id))
}

func (s *Server) handleImportProfile(c *gin.Context) {
	file, _, err := c.Request.FormFile("file")
	if err != nil {
		fail(c, 400, "请上传 JSON 文件")
		return
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, 1<<20))
	if err != nil {
		fail(c, 400, err.Error())
		return
	}
	var cfg usqueFullConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		fail(c, 400, "无效的 usque 配置 JSON")
		return
	}
	dataDir := settingOr(s.store, "data_dir", "./data")
	configPath := fmt.Sprintf("%s/configs/imported-%d.json", dataDir, time.Now().UnixNano())
	os.MkdirAll(dataDir+"/configs", 0o700)
	if err := os.WriteFile(configPath, data, 0o600); err != nil {
		fail(c, 500, err.Error())
		return
	}
	get := func(k string) string {
		if v, ok := cfg[k].(string); ok {
			return v
		}
		return ""
	}
	name := "imported-" + time.Now().Format("0102150405")
	pid, err := s.store.CreateProfile(name, configPath, get("ipv4"), get("ipv6"), "socks")
	if err != nil {
		fail(c, 500, err.Error())
		return
	}
	ok(c, gin.H{"id": pid})
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// ---------- 账号详情 / 可用性探测(FR:账号管理) ----------

// profileCreds 从 usque 配置文件取 device id 与 access_token。
func profileCreds(p *store.Profile) (id, token string, err error) {
	cfg, err := readConfigFile(p.ConfigPath)
	if err != nil {
		return "", "", fmt.Errorf("读取配置文件失败: %w", err)
	}
	str := func(k string) string {
		if v, ok := cfg[k].(string); ok {
			return v
		}
		return ""
	}
	id, token = str("id"), str("access_token")
	if id == "" || token == "" {
		return "", "", fmt.Errorf("配置文件缺少 id / access_token")
	}
	return id, token, nil
}

// handleGetAccount 账号详情:Cloudflare 账号信息 + 设备列表。
func (s *Server) handleGetAccount(c *gin.Context) {
	id, _ := strconv.ParseInt(c.Param("id"), 10, 64)
	p, err := s.store.GetProfile(id)
	if err != nil {
		fail(c, 404, "配置不存在")
		return
	}
	devID, token, err := profileCreds(p)
	if err != nil {
		fail(c, 500, err.Error())
		return
	}
	account, err := cloudflare.GetAccount(devID, token)
	if err != nil {
		fail(c, 502, "获取账号信息失败: "+err.Error())
		return
	}
	devices, devErr := cloudflare.GetDevices(devID, token)
	ok(c, gin.H{"account": account, "devices": devices, "devices_error": devErrMsg(devErr)})
}

func devErrMsg(err error) string {
	if err != nil {
		return err.Error()
	}
	return ""
}

// handleCheckAccount 探测账号是否可用:凭据调 Cloudflare account API,
// 200 = 可用;401/403/404 = token 失效或账号被注销。
func (s *Server) handleCheckAccount(c *gin.Context) {
	id, _ := strconv.ParseInt(c.Param("id"), 10, 64)
	p, err := s.store.GetProfile(id)
	if err != nil {
		fail(c, 404, "配置不存在")
		return
	}
	devID, token, err := profileCreds(p)
	if err != nil {
		fail(c, 500, err.Error())
		return
	}
	account, err := cloudflare.GetAccount(devID, token)
	if err != nil {
		ok(c, gin.H{"available": false, "error": err.Error()})
		return
	}
	ok(c, gin.H{
		"available":    true,
		"account_type": account.AccountType,
		"account_id":   account.ID,
		"quota":        account.Quota,
		"premium_data": account.PremiumData,
		"warp_plus":    account.WarpPlus,
		"updated":      account.Updated,
	})
}

// ---------- instance ----------

func settingInt(st *store.Store, key, def string) int {
	if v, err := strconv.Atoi(settingOr(st, key, def)); err == nil {
		return v
	}
	v, _ := strconv.Atoi(def)
	return v
}

func settingOr(st *store.Store, key, def string) string {
	if v, err := st.GetSetting(key); err == nil && v != "" {
		return v
	}
	return def
}

func (s *Server) portAllocator() *manager.PortAllocator {
	return manager.NewPortAllocator(
		settingInt(s.store, "port_min", "20000"),
		settingInt(s.store, "port_max", "20100"),
		s.store.UsedPorts,
	)
}

func (s *Server) handleStartInstance(c *gin.Context) {
	id, _ := strconv.ParseInt(c.Param("id"), 10, 64)
	p, err := s.store.GetProfile(id)
	if err != nil {
		fail(c, 404, "配置不存在")
		return
	}
	var body struct {
		Mode  string            `json:"mode"` // socks | http
		Bind  string            `json:"bind"`
		Port  int               `json:"port"` // 0 = 自动
		Extra manager.ExtraArgs `json:"extra"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		fail(c, 400, "参数错误")
		return
	}
	if body.Mode == "" {
		body.Mode = p.Mode
	}
	if body.Mode != "socks" && body.Mode != "http" {
		fail(c, 400, "mode 必须为 socks 或 http")
		return
	}
	if body.Bind == "" {
		body.Bind = "0.0.0.0"
	}

	alloc := s.portAllocator()
	port := body.Port
	if port == 0 {
		port, err = alloc.Allocate()
		if err != nil {
			fail(c, 409, err.Error())
			return
		}
	} else if err := alloc.CheckManual(port); err != nil {
		fail(c, 409, err.Error())
		return
	}

	inst, err := s.manager.StartInstance(p, body.Mode, body.Bind, port, body.Extra)
	if err != nil {
		fail(c, 409, err.Error())
		return
	}
	// 启动后 2s 存活检查由 manager goroutine 完成;这里短暂等待后返回状态
	time.Sleep(100 * time.Millisecond)
	// 异步连通遍历(FR:启动时端点×connect-port 遍历直至连通)+ 首次出口探测去重(FR-7.1)
	go func() {
		time.Sleep(3 * time.Second)
		cur, err := s.store.GetInstance(inst.ID)
		if err != nil || cur == nil {
			return
		}
		if s.connector.Enabled() {
			// 状态不限:端点不可连时 usque 可能在存活判定前就退出,同样进入遍历换组合重启
			var ok bool
			if cur, ok = s.connector.EnsureConnected(cur); !ok {
				return // 全部组合不通,connect_state=failed 已标记
			}
		} else if cur.Status != "running" {
			return
		}
		if cur.Status == "running" {
			s.deduper.CheckAndDedupe(cur)
		}
	}()
	cur, _ := s.store.GetInstance(inst.ID)
	ok(c, cur)
}

func (s *Server) handleStopInstance(c *gin.Context) {
	id, _ := strconv.ParseInt(c.Param("id"), 10, 64)
	inst, err := s.store.GetInstanceByProfile(id)
	if err != nil || inst == nil {
		fail(c, 404, "无实例记录")
		return
	}
	if err := s.manager.StopInstance(inst); err != nil {
		fail(c, 500, err.Error())
		return
	}
	cur, _ := s.store.GetInstance(inst.ID)
	ok(c, cur)
}

func (s *Server) handleLogs(c *gin.Context) {
	id, _ := strconv.ParseInt(c.Param("id"), 10, 64)
	inst, err := s.store.GetInstanceByProfile(id)
	if err != nil || inst == nil {
		fail(c, 404, "无实例记录")
		return
	}
	s.manager.Mu.RLock()
	ring := s.manager.Logs[inst.ID]
	s.manager.Mu.RUnlock()
	if ring == nil {
		ok(c, gin.H{"lines": []string{}})
		return
	}
	if c.Query("follow") != "1" {
		ok(c, gin.H{"lines": ring.Snapshot()})
		return
	}
	// SSE follow
	c.Header("Content-Type", "text/event-stream")
	c.Header("Cache-Control", "no-cache")
	c.Header("Connection", "keep-alive")
	flusher := c.Writer.(http.Flusher)
	for _, line := range ring.Snapshot() {
		fmt.Fprintf(c.Writer, "data: %s\n\n", line)
	}
	flusher.Flush()
	ch := ring.Subscribe()
	defer ring.Unsubscribe(ch)
	ctx := c.Request.Context()
	for {
		select {
		case <-ctx.Done():
			return
		case line := <-ch:
			fmt.Fprintf(c.Writer, "data: %s\n\n", line)
			flusher.Flush()
		}
	}
}

// ---------- endpoints(WARP 端点管理) ----------

// endpointList 解析设置中的端点 IP 列表。
func (s *Server) endpointList() []string {
	var eps []string
	v, _ := s.store.GetSetting("endpoints")
	json.Unmarshal([]byte(v), &eps)
	return eps
}

func (s *Server) connectPortList() []int {
	var ps []int
	v, _ := s.store.GetSetting("connect_ports")
	json.Unmarshal([]byte(v), &ps)
	return ps
}

// endpointUsers 使用指定端点的运行中实例(ExtraArgs.endpoint 匹配)。
type endpointUser struct {
	InstanceID int64  `json:"instance_id"`
	ProfileID  int64  `json:"profile_id"`
	Name       string `json:"name"`
	Mode       string `json:"mode"`
	Listen     string `json:"listen"`
	Status     string `json:"status"`
	EgressIP   string `json:"egress_ip"`
	EgressColo string `json:"egress_colo"`
}

func (s *Server) endpointUsers(ip string) []endpointUser {
	instances, _ := s.store.ListInstances()
	profiles, _ := s.store.ListProfiles()
	byID := map[int64]*store.Profile{}
	for _, p := range profiles {
		byID[p.ID] = p
	}
	users := []endpointUser{}
	for _, inst := range instances {
		var ex manager.ExtraArgs
		json.Unmarshal([]byte(inst.ExtraArgs), &ex)
		if ex.Endpoint != ip {
			continue
		}
		u := endpointUser{InstanceID: inst.ID, ProfileID: inst.ProfileID,
			Mode: inst.Mode, Listen: fmt.Sprintf("%s:%d", inst.BindAddr, inst.Port),
			Status: inst.Status, EgressIP: inst.EgressIP, EgressColo: inst.EgressColo}
		if p := byID[inst.ProfileID]; p != nil {
			u.Name = p.Name
		}
		users = append(users, u)
	}
	return users
}

// endpointView 列表/详情共用的端点视图。
func (s *Server) endpointView(ip string, withUsers bool) gin.H {
	s.epMu.Lock()
	last := s.epProbes[ip]
	s.epMu.Unlock()
	view := gin.H{"ip": ip}
	if last != nil {
		view["last_probe"] = last
		view["best_latency_ms"] = last.BestLatencyMS()
	} else {
		view["last_probe"] = nil
		view["best_latency_ms"] = nil
	}
	if withUsers {
		view["users"] = s.endpointUsers(ip)
	}
	return view
}

func (s *Server) handleListEndpoints(c *gin.Context) {
	out := []gin.H{}
	for _, ip := range s.endpointList() {
		v := s.endpointView(ip, false)
		users := s.endpointUsers(ip)
		n := 0
		for _, u := range users {
			if u.Status == "running" || u.Status == "starting" {
				n++
			}
		}
		v["running_users"] = n
		out = append(out, v)
	}
	ok(c, gin.H{"endpoints": out, "connect_ports": s.connectPortList()})
}

func (s *Server) handleGetEndpoint(c *gin.Context) {
	ip := c.Param("ip")
	for _, e := range s.endpointList() {
		if e == ip {
			ok(c, s.endpointView(ip, true))
			return
		}
	}
	fail(c, 404, "端点不存在")
}

func (s *Server) handleProbeEndpoint(c *gin.Context) {
	ip := c.Param("ip")
	found := false
	for _, e := range s.endpointList() {
		if e == ip {
			found = true
			break
		}
	}
	if !found {
		fail(c, 404, "端点不存在")
		return
	}
	res := probe.ProbeEndpoint(ip, s.connectPortList())
	s.epMu.Lock()
	s.epProbes[ip] = res
	s.epMu.Unlock()
	view := s.endpointView(ip, true)
	ok(c, view)
}

// ---------- jobs / overview / probe / orphans ----------

func (s *Server) handleJobs(c *gin.Context) {
	jobs, err := s.store.JobsByBatch(c.Param("batch_id"))
	if err != nil {
		fail(c, 500, err.Error())
		return
	}
	ok(c, jobs)
}

func (s *Server) handleOverview(c *gin.Context) {
	views, err := s.profileViews()
	if err != nil {
		fail(c, 500, err.Error())
		return
	}
	running, exited := 0, 0
	for _, v := range views {
		if v.Instance != nil {
			switch v.Instance.Status {
			case "running", "starting":
				running++
			case "exited":
				exited++
			}
		}
	}
	portMin := settingInt(s.store, "port_min", "20000")
	portMax := settingInt(s.store, "port_max", "20100")
	s.orphMu.RLock()
	orphans := s.orphans
	s.orphMu.RUnlock()
	ok(c, gin.H{
		"profile_total": len(views),
		"running":       running,
		"exited":        exited,
		"port_used":     len(views) - running - exited + running + exited, // 占用记录数以 instances 计
		"port_total":    portMax - portMin + 1,
		"instances":     views,
		"orphans":       orphans,
	})
}

func (s *Server) handleProbe(c *gin.Context) {
	id, _ := strconv.ParseInt(c.Param("id"), 10, 64)
	inst, err := s.store.GetInstanceByProfile(id)
	if err != nil || inst == nil || inst.Status != "running" {
		fail(c, 409, "实例未运行")
		return
	}
	res, err := probe.Probe(inst.Mode, inst.BindAddr, inst.Port)
	if err != nil {
		fail(c, 502, "探测失败: "+err.Error())
		return
	}
	s.store.UpdateInstanceEgress(inst.ID, res.EgressIP, res.Colo, inst.EgressDup, inst.DedupState)
	ok(c, res)
}

func (s *Server) handleDedupStatus(c *gin.Context) {
	instances, _ := s.store.ListInstances()
	conflicts := []gin.H{}
	for i, a := range instances {
		if a.Status != "running" || a.EgressIP == "" {
			continue
		}
		for _, b := range instances[i+1:] {
			if b.Status == "running" && b.EgressIP == a.EgressIP {
				conflicts = append(conflicts, gin.H{"a": a.ID, "b": b.ID, "ip": a.EgressIP})
			}
		}
	}
	ok(c, gin.H{"instances": instances, "conflicts": conflicts})
}

func (s *Server) handleOrphanStop(c *gin.Context) {
	var body struct {
		Pid int `json:"pid"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || body.Pid <= 1 {
		fail(c, 400, "参数错误")
		return
	}
	if err := killProc(body.Pid); err != nil {
		fail(c, 500, err.Error())
		return
	}
	s.SetOrphans(nil)
	ok(c, nil)
}

func killProc(pid int) error {
	if err := syscall.Kill(-pid, syscall.SIGTERM); err != nil && err != syscall.ESRCH {
		return err
	}
	if err := syscall.Kill(pid, syscall.SIGTERM); err != nil && err != syscall.ESRCH {
		return err
	}
	return nil
}

// ---------- 路由 ----------

// Router 构建 gin 引擎并注册路由与静态资源。
func (s *Server) Router() *gin.Engine {
	r := gin.New()
	r.Use(gin.Logger(), gin.Recovery())

	api := r.Group("/api")
	{
		api.GET("/status", s.handleStatus)
		api.POST("/auth/init", s.handleInitPassword) // 首次设密 / 改密
		api.POST("/auth/login", s.handleLogin)
		api.POST("/auth/logout", s.handleLogout)

		auth := api.Group("", s.AuthMiddleware())
		{
			auth.GET("/profiles", s.handleListProfiles)
			auth.POST("/profiles", s.handleCreateProfiles)
			auth.GET("/profiles/:id", s.handleGetProfile)
			auth.DELETE("/profiles/:id", s.handleDeleteProfile)
			auth.GET("/profiles/:id/export", s.handleExportProfile)
			auth.GET("/profiles/:id/account", s.handleGetAccount)
			auth.POST("/profiles/:id/check", s.handleCheckAccount)
			auth.POST("/profiles/import", s.handleImportProfile)
			auth.POST("/profiles/:id/instance", s.handleStartInstance)
			auth.DELETE("/profiles/:id/instance", s.handleStopInstance)
			auth.GET("/profiles/:id/logs", s.handleLogs)
			auth.GET("/jobs/:batch_id", s.handleJobs)
			auth.GET("/overview", s.handleOverview)
			auth.POST("/probe/:id", s.handleProbe)
			auth.GET("/endpoints", s.handleListEndpoints)
			auth.GET("/endpoints/:ip", s.handleGetEndpoint)
			auth.POST("/endpoints/:ip/probe", s.handleProbeEndpoint)
			auth.GET("/dedup/status", s.handleDedupStatus)
			auth.POST("/orphans/stop", s.handleOrphanStop)
			auth.GET("/settings", s.handleGetSettings)
			auth.PUT("/settings", s.handlePutSettings)
		}
	}

	// 前端静态资源(embed)
	sub, err := fs.Sub(web.Dist, "dist")
	if err == nil {
		r.NoRoute(func(c *gin.Context) {
			if strings.HasPrefix(c.Request.URL.Path, "/api/") {
				fail(c, 404, "接口不存在")
				return
			}
			path := c.Request.URL.Path
			if path == "/" {
				path = "/index.html"
			}
			f, err := sub.Open(strings.TrimPrefix(path, "/"))
			if err != nil {
				// SPA fallback
				index, err2 := sub.Open("index.html")
				if err2 != nil {
					fail(c, 404, "前端资源缺失")
					return
				}
				defer index.Close()
				c.Data(http.StatusOK, "text/html; charset=utf-8", readAll(index))
				return
			}
			defer f.Close()
			c.Data(http.StatusOK, contentType(path), readAll(f))
		})
	}
	return r
}

func readAll(f fs.File) []byte {
	data, _ := io.ReadAll(f)
	return data
}

func contentType(path string) string {
	switch {
	case strings.HasSuffix(path, ".html"):
		return "text/html; charset=utf-8"
	case strings.HasSuffix(path, ".js"):
		return "application/javascript; charset=utf-8"
	case strings.HasSuffix(path, ".css"):
		return "text/css; charset=utf-8"
	case strings.HasSuffix(path, ".svg"):
		return "image/svg+xml"
	case strings.HasSuffix(path, ".png"):
		return "image/png"
	default:
		return "application/octet-stream"
	}
}
