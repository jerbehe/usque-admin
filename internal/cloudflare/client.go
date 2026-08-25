// Package cloudflare 直连 Cloudflare WARP 注册 API(账号信息/设备列表),
// 与 usque 内核 api.GetAccount/GetDevices 同源:api.cloudflareclient.com/v0a4471。
package cloudflare

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

const (
	apiURL     = "https://api.cloudflareclient.com"
	apiVersion = "v0a4471"
)

var headers = map[string]string{
	"User-Agent":        "WARP for Android",
	"CF-Client-Version": "a-6.35-4471",
	"Content-Type":      "application/json; charset=UTF-8",
	"Connection":        "Keep-Alive",
}

// Account 账号信息(models.Account 同构)。
type Account struct {
	ID                   string `json:"id"`
	AccountType          string `json:"account_type,omitempty"`
	Created              string `json:"created,omitempty"`
	Updated              string `json:"updated,omitempty"`
	PremiumData          int    `json:"premium_data,omitempty"`
	Quota                int    `json:"quota,omitempty"`
	WarpPlus             bool   `json:"warp_plus,omitempty"`
	ReferralCount        int    `json:"referral_count,omitempty"`
	ReferralRenewalCount int    `json:"referral_countdown,omitempty"`
	License              string `json:"license,omitempty"`
}

// Device 设备信息。
type Device struct {
	ID        string `json:"id"`
	Type      string `json:"type,omitempty"`
	Model     string `json:"model,omitempty"`
	Name      string `json:"name,omitempty"`
	Created   string `json:"created,omitempty"`
	Activated string `json:"activated,omitempty"`
	Active    bool   `json:"active"`
	Role      string `json:"role,omitempty"`
}

// get 通用 GET,非 200 返回带状态码的错误(区分 token 失效/账号不存在)。
func get(path, token string) ([]byte, int, error) {
	req, err := http.NewRequest(http.MethodGet, apiURL+"/"+apiVersion+path, nil)
	if err != nil {
		return nil, 0, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("请求 Cloudflare API 失败: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, resp.StatusCode, err
	}
	return body, resp.StatusCode, nil
}

// GetAccount 查询账号信息;deviceID/token 来自 usque 配置文件。
func GetAccount(deviceID, token string) (*Account, error) {
	body, status, err := get("/reg/"+deviceID+"/account", token)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d: %s", status, snippet(body))
	}
	var a Account
	if err := json.Unmarshal(body, &a); err != nil {
		return nil, err
	}
	return &a, nil
}

// GetDevices 查询账号下设备列表。
func GetDevices(deviceID, token string) ([]Device, error) {
	body, status, err := get("/reg/"+deviceID+"/devices", token)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d: %s", status, snippet(body))
	}
	var ds []Device
	if err := json.Unmarshal(body, &ds); err != nil {
		return nil, err
	}
	return ds, nil
}

func snippet(body []byte) string {
	s := string(body)
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}
