// Package store 提供 SQLite 持久化:profiles / instances / jobs / settings 四表与访问层。
package store

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

// Profile 一条 WARP 账号配置(配置文件即账号真身,DB 仅存元数据)。
type Profile struct {
	ID         int64     `json:"id"`
	Name       string    `json:"name"`
	ConfigPath string    `json:"config_path"`
	IPv4       string    `json:"ipv4"`
	IPv6       string    `json:"ipv6"`
	Mode       string    `json:"mode"` // socks | http(缺省监听模式)
	CreatedAt  time.Time `json:"created_at"`
	// 运行时联查字段(非表列)
	Instance *Instance `json:"instance,omitempty"`
}

// Instance 一个 profile 的活跃实例记录。
type Instance struct {
	ID           int64  `json:"id"`
	ProfileID    int64  `json:"profile_id"`
	Mode         string `json:"mode"`
	BindAddr     string `json:"bind_addr"`
	Port         int    `json:"port"`
	ExtraArgs    string `json:"extra_args,omitempty"` // JSON
	Argv         string `json:"argv,omitempty"`       // JSON 数组,接管校验指纹
	PidStarttime string `json:"pid_starttime,omitempty"`
	Status       string `json:"status"` // stopped|starting|running|exited
	Pid          int    `json:"pid,omitempty"`
	LastExit     string `json:"last_exit,omitempty"`
	EgressIP     string `json:"egress_ip,omitempty"`
	EgressColo   string `json:"egress_colo,omitempty"`
	EgressDup    bool   `json:"egress_dup"`
	DedupState   string `json:"dedup_state,omitempty"` // ""|dup|exhausted
	// ConnectState 连通遍历进度:"trying <endpoint:port>"|"ok <endpoint:port>"|"failed"
	ConnectState string    `json:"connect_state,omitempty"`
	UpdatedAt    time.Time `json:"updated_at"`
}

// Job 注册异步任务。
type Job struct {
	ID         int64      `json:"id"`
	BatchID    string     `json:"batch_id"`
	Type       string     `json:"type"`
	Params     string     `json:"params"` // JSON
	Status     string     `json:"status"` // queued|running|success|failed
	Result     string     `json:"result,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
	FinishedAt *time.Time `json:"finished_at,omitempty"`
	ProfileID  int64      `json:"profile_id,omitempty"`
}

// Store 线程安全的 SQLite 访问层。modernc sqlite 驱动在并发写时返回
// SQLITE_BUSY,统一用一把写锁串行化写事务。
type Store struct {
	db *sql.DB
	mu sync.Mutex
}

func Open(path string) (*Store, error) {
	db, err := sql.Open("sqlite", path+"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() error { return s.db.Close() }

func (s *Store) migrate() error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS profiles (
			id          INTEGER PRIMARY KEY AUTOINCREMENT,
			name        TEXT NOT NULL,
			config_path TEXT NOT NULL UNIQUE,
			ipv4        TEXT, ipv6 TEXT,
			mode        TEXT NOT NULL DEFAULT 'socks' CHECK(mode IN ('socks','http')),
			created_at  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
		)`,
		`CREATE TABLE IF NOT EXISTS instances (
			id            INTEGER PRIMARY KEY AUTOINCREMENT,
			profile_id    INTEGER NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
			mode          TEXT NOT NULL CHECK(mode IN ('socks','http')),
			bind_addr     TEXT NOT NULL DEFAULT '0.0.0.0',
			port          INTEGER NOT NULL UNIQUE,
			extra_args    TEXT,
			argv          TEXT,
			pid_starttime TEXT,
			status        TEXT NOT NULL DEFAULT 'stopped',
			pid           INTEGER,
			last_exit     TEXT,
			egress_ip     TEXT, egress_colo TEXT,
			egress_dup    INTEGER NOT NULL DEFAULT 0,
			dedup_state   TEXT NOT NULL DEFAULT '',
			updated_at    DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
		)`,
		`CREATE TABLE IF NOT EXISTS jobs (
			id           INTEGER PRIMARY KEY AUTOINCREMENT,
			batch_id     TEXT NOT NULL,
			type         TEXT NOT NULL,
			params       TEXT,
			status       TEXT NOT NULL DEFAULT 'queued',
			result       TEXT,
			profile_id   INTEGER,
			created_at   DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
			finished_at  DATETIME
		)`,
		`CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT)`,
	}
	for _, q := range stmts {
		if _, err := s.db.Exec(q); err != nil {
			return fmt.Errorf("migrate: %w", err)
		}
	}
	// 轻量列迁移:老库补 connect_state
	if !s.hasColumn("instances", "connect_state") {
		if _, err := s.db.Exec(`ALTER TABLE instances ADD COLUMN connect_state TEXT NOT NULL DEFAULT ''`); err != nil {
			return fmt.Errorf("migrate connect_state: %w", err)
		}
	}
	return nil
}

func (s *Store) hasColumn(table, col string) bool {
	rows, err := s.db.Query(fmt.Sprintf(`PRAGMA table_info(%s)`, table))
	if err != nil {
		return false
	}
	defer rows.Close()
	for rows.Next() {
		var cid int
		var name, typ string
		var notNull, pk int
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &typ, &notNull, &dflt, &pk); err != nil {
			return false
		}
		if name == col {
			return true
		}
	}
	return false
}

// ---------- settings ----------

// DefaultSettings 默认值(设计文档 T1.2.2)。
func DefaultSettings() map[string]string {
	return map[string]string{
		"usque_bin":         "usque",
		"data_dir":          "./data",
		"port_min":          "20000",
		"port_max":          "20100",
		"batch_max":         "5",
		"register_interval": "30",   // 秒,批量注册任务间隔
		"register_retry":    "2",    // 失败重试次数
		"retry_interval":    "30",   // 秒,重试间隔
		"auto_restart":      "off",  // on|off
		"shutdown_policy":   "stop", // stop|keep
		"listen_addr":       "127.0.0.1:8080",
		"dedup_retry_max":   "5",
		"dedup_exhaust_n":   "3",
		"patrol_interval":   "600", // 秒,出口巡检周期
		"endpoint_traverse": "on",  // 启动时遍历 端点IP×connect-port 直至连通
		"endpoints":         `["162.159.192.0","162.159.193.0","162.159.198.0","188.114.96.0","188.114.97.0"]`,
		"connect_ports":     `[8443,443,2053,2083,2087,2096]`, // 8443 优先:部分网络会丢弃 UDP/443 的 QUIC 流量
		"admin_password":    "",                               // bcrypt 哈希,空 = 未初始化
	}
}

func (s *Store) EnsureDefaults() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, v := range DefaultSettings() {
		if _, err := s.db.Exec(`INSERT OR IGNORE INTO settings(key,value) VALUES(?,?)`, k, v); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) GetSetting(key string) (string, error) {
	var v string
	err := s.db.QueryRow(`SELECT value FROM settings WHERE key=?`, key).Scan(&v)
	if err == sql.ErrNoRows {
		return "", nil
	}
	return v, err
}

func (s *Store) AllSettings() (map[string]string, error) {
	rows, err := s.db.Query(`SELECT key,value FROM settings`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	m := map[string]string{}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		m[k] = v
	}
	return m, rows.Err()
}

// SetSettings 批量写设置(不改 admin_password 之外的敏感逻辑,密码走专用接口)。
func (s *Store) SetSettings(kv map[string]string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	for k, v := range kv {
		if _, err := tx.Exec(`INSERT INTO settings(key,value) VALUES(?,?)
			ON CONFLICT(key) DO UPDATE SET value=excluded.value`, k, v); err != nil {
			tx.Rollback()
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) SetSetting(key, val string) error {
	return s.SetSettings(map[string]string{key: val})
}

// ---------- profiles ----------

const profileCols = `id,name,config_path,ipv4,ipv6,mode,created_at`

func scanProfile(row interface{ Scan(...any) error }) (*Profile, error) {
	p := &Profile{}
	err := row.Scan(&p.ID, &p.Name, &p.ConfigPath, &p.IPv4, &p.IPv6, &p.Mode, &p.CreatedAt)
	if err != nil {
		return nil, err
	}
	return p, nil
}

func (s *Store) ListProfiles() ([]*Profile, error) {
	rows, err := s.db.Query(`SELECT ` + profileCols + ` FROM profiles ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Profile
	for rows.Next() {
		p, err := scanProfile(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Store) GetProfile(id int64) (*Profile, error) {
	return scanProfile(s.db.QueryRow(`SELECT `+profileCols+` FROM profiles WHERE id=?`, id))
}

func (s *Store) CreateProfile(name, configPath, ipv4, ipv6, mode string) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, err := s.db.Exec(`INSERT INTO profiles(name,config_path,ipv4,ipv6,mode) VALUES(?,?,?,?,?)`,
		name, configPath, ipv4, ipv6, mode)
	if err != nil {
		return 0, err
	}
	return r.LastInsertId()
}

// UpdateProfileIPs 注册成功后回填隧道地址。
func (s *Store) UpdateProfileIPs(id int64, ipv4, ipv6 string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`UPDATE profiles SET ipv4=?, ipv6=? WHERE id=?`, ipv4, ipv6, id)
	return err
}

func (s *Store) DeleteProfile(id int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`DELETE FROM profiles WHERE id=?`, id)
	return err
}

// ---------- instances ----------

const instanceCols = `id,profile_id,mode,bind_addr,port,extra_args,argv,pid_starttime,status,pid,last_exit,egress_ip,egress_colo,egress_dup,dedup_state,connect_state,updated_at`

func scanInstance(row interface{ Scan(...any) error }) (*Instance, error) {
	i := &Instance{}
	var extra, argv, starttime, lastExit, egressIP, egressColo, dedup, connect sql.NullString
	err := row.Scan(&i.ID, &i.ProfileID, &i.Mode, &i.BindAddr, &i.Port, &extra, &argv, &starttime,
		&i.Status, &i.Pid, &lastExit, &egressIP, &egressColo, &i.EgressDup, &dedup, &connect, &i.UpdatedAt)
	if err != nil {
		return nil, err
	}
	i.ExtraArgs, i.Argv, i.PidStarttime = extra.String, argv.String, starttime.String
	i.LastExit, i.EgressIP, i.EgressColo, i.DedupState = lastExit.String, egressIP.String, egressColo.String, dedup.String
	i.ConnectState = connect.String
	return i, nil
}

func (s *Store) ListInstances() ([]*Instance, error) {
	rows, err := s.db.Query(`SELECT ` + instanceCols + ` FROM instances ORDER BY port`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Instance
	for rows.Next() {
		i, err := scanInstance(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, i)
	}
	return out, rows.Err()
}

func (s *Store) GetInstance(id int64) (*Instance, error) {
	return scanInstance(s.db.QueryRow(`SELECT `+instanceCols+` FROM instances WHERE id=?`, id))
}

func (s *Store) GetInstanceByProfile(pid int64) (*Instance, error) {
	return scanInstance(s.db.QueryRow(`SELECT `+instanceCols+` FROM instances WHERE profile_id=? ORDER BY id DESC LIMIT 1`, pid))
}

// CreateInstance 创建实例记录;port 唯一约束兜底并发分配。
func (s *Store) CreateInstance(in *Instance) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, err := s.db.Exec(`INSERT INTO instances(profile_id,mode,bind_addr,port,extra_args,argv,pid_starttime,status,pid,updated_at)
		VALUES(?,?,?,?,?,?,?,?,?,CURRENT_TIMESTAMP)`,
		in.ProfileID, in.Mode, in.BindAddr, in.Port, in.ExtraArgs, in.Argv, in.PidStarttime, in.Status, in.Pid)
	if err != nil {
		return 0, err
	}
	return r.LastInsertId()
}

func (s *Store) UpdateInstanceStatus(id int64, status string, pid int, lastExit string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`UPDATE instances SET status=?, pid=?, last_exit=?, updated_at=CURRENT_TIMESTAMP WHERE id=?`,
		status, pid, lastExit, id)
	return err
}

func (s *Store) UpdateInstanceProc(id int64, status string, pid int, argv []string, starttime string) error {
	argvJSON, _ := json.Marshal(argv)
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`UPDATE instances SET status=?, pid=?, argv=?, pid_starttime=?, updated_at=CURRENT_TIMESTAMP WHERE id=?`,
		status, pid, string(argvJSON), starttime, id)
	return err
}

func (s *Store) UpdateInstanceEgress(id int64, ip, colo string, dup bool, dedupState string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`UPDATE instances SET egress_ip=?, egress_colo=?, egress_dup=?, dedup_state=?, updated_at=CURRENT_TIMESTAMP WHERE id=?`,
		ip, colo, dup, dedupState, id)
	return err
}

// UpdateInstanceConnectState 更新连通遍历进度。
func (s *Store) UpdateInstanceConnectState(id int64, state string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`UPDATE instances SET connect_state=?, updated_at=CURRENT_TIMESTAMP WHERE id=?`, state, id)
	return err
}

func (s *Store) DeleteInstance(id int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`DELETE FROM instances WHERE id=?`, id)
	return err
}

func (s *Store) UsedPorts() (map[int]bool, error) {
	rows, err := s.db.Query(`SELECT port FROM instances`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	m := map[int]bool{}
	for rows.Next() {
		var p int
		if err := rows.Scan(&p); err != nil {
			return nil, err
		}
		m[p] = true
	}
	return m, rows.Err()
}

// ---------- jobs ----------

func (s *Store) CreateJob(j *Job) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, err := s.db.Exec(`INSERT INTO jobs(batch_id,type,params,status,profile_id) VALUES(?,?,?,?,?)`,
		j.BatchID, j.Type, j.Params, "queued", j.ProfileID)
	if err != nil {
		return 0, err
	}
	return r.LastInsertId()
}

func (s *Store) UpdateJob(id int64, status, result string, profileID int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var fin any
	if status == "success" || status == "failed" {
		fin = time.Now().UTC()
	}
	_, err := s.db.Exec(`UPDATE jobs SET status=?, result=?, profile_id=?, finished_at=? WHERE id=?`,
		status, result, profileID, fin, id)
	return err
}

func (s *Store) GetJob(id int64) (*Job, error) {
	j := &Job{}
	var fin sql.NullTime
	var result sql.NullString
	err := s.db.QueryRow(`SELECT id,batch_id,type,params,status,result,created_at,finished_at,profile_id FROM jobs WHERE id=?`, id).
		Scan(&j.ID, &j.BatchID, &j.Type, &j.Params, &j.Status, &result, &j.CreatedAt, &fin, &j.ProfileID)
	if err != nil {
		return nil, err
	}
	j.Result = result.String
	if fin.Valid {
		j.FinishedAt = &fin.Time
	}
	return j, nil
}

func (s *Store) JobsByBatch(batchID string) ([]*Job, error) {
	rows, err := s.db.Query(`SELECT id,batch_id,type,params,status,result,created_at,finished_at,profile_id FROM jobs WHERE batch_id=? ORDER BY id`, batchID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Job
	for rows.Next() {
		j := &Job{}
		var fin sql.NullTime
		var result sql.NullString
		if err := rows.Scan(&j.ID, &j.BatchID, &j.Type, &j.Params, &j.Status, &result, &j.CreatedAt, &fin, &j.ProfileID); err != nil {
			return nil, err
		}
		j.Result = result.String
		if fin.Valid {
			j.FinishedAt = &fin.Time
		}
		out = append(out, j)
	}
	return out, rows.Err()
}
