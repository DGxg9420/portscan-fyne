package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type Proto string

const (
	ProtoTCP  Proto = "tcp"
	ProtoUDP  Proto = "udp"
	ProtoBoth Proto = "both"
	ProtoURL  Proto = "url"
)

type Status string

const (
	StatusOpen     Status = "open"
	StatusClosed   Status = "closed"
	StatusFiltered Status = "filtered"
	StatusMaybe    Status = "maybe" // UDP: open|filtered
	StatusError    Status = "error"
)

type ScanConfig struct {
	Target         string
	PortsExpr      string
	Proto          Proto
	Concurrency    int
	Timeout        time.Duration
	Retries        int
	URLTemplate    string
	Method         string
	Insecure       bool
	FollowRedirect bool
}

type ScanResult struct {
	Port       int    `json:"port"`
	Proto      string `json:"proto"`
	Status     Status `json:"status"`
	URL        string `json:"url,omitempty"`
	HTTPStatus int    `json:"http_status,omitempty"`
	Detail     string `json:"detail"`
}

type Progress struct {
	Done    int
	Total   int
	Rate    float64
	Elapsed time.Duration
	ETA     time.Duration
	HasETA  bool
	Running bool
}

// ---------- 端口表达式 ----------

func parsePorts(expr string) ([]int, error) {
	set := make(map[int]bool)
	for _, part := range strings.Split(expr, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if strings.Contains(part, "-") {
			bounds := strings.SplitN(part, "-", 2)
			lo, err := strconv.Atoi(strings.TrimSpace(bounds[0]))
			if err != nil {
				return nil, fmt.Errorf("非法端口: %s", part)
			}
			hi, err := strconv.Atoi(strings.TrimSpace(bounds[1]))
			if err != nil {
				return nil, fmt.Errorf("非法端口: %s", part)
			}
			if lo < 1 || hi > 65535 || lo > hi {
				return nil, fmt.Errorf("端口范围非法(应为 1-65535 且左≤右): %s", part)
			}
			for p := lo; p <= hi; p++ {
				set[p] = true
			}
		} else {
			p, err := strconv.Atoi(part)
			if err != nil || p < 1 || p > 65535 {
				return nil, fmt.Errorf("非法端口: %s", part)
			}
			set[p] = true
		}
	}
	ports := make([]int, 0, len(set))
	for p := range set {
		ports = append(ports, p)
	}
	sort.Ints(ports)
	return ports, nil
}

// ---------- 错误分类 ----------

func classifyNetErr(err error) (Status, string) {
	if errors.Is(err, context.Canceled) {
		return StatusClosed, "已取消"
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return StatusFiltered, "超时(无响应或被过滤)"
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "refused"):
		return StatusClosed, "连接被拒绝(端口未监听)"
	case strings.Contains(msg, "no such host") || strings.Contains(msg, "lookup"):
		return StatusError, "域名解析失败"
	case strings.Contains(msg, "network is unreachable") || strings.Contains(msg, "no route"):
		return StatusError, "网络不可达"
	default:
		return StatusError, err.Error()
	}
}

func classifyHTTPErr(err error) (Status, string) {
	if errors.Is(err, context.Canceled) {
		return StatusClosed, "已取消"
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return StatusFiltered, "超时(无响应或被过滤)"
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "refused"):
		return StatusClosed, "连接被拒绝(端口未监听)"
	case strings.Contains(msg, "no such host") || strings.Contains(msg, "lookup"):
		return StatusError, "域名解析失败"
	case strings.Contains(msg, "tls") || strings.Contains(msg, "x509") || strings.Contains(msg, "certificate"):
		return StatusError, "TLS/证书错误"
	case strings.Contains(msg, "http response to https"):
		return StatusError, "协议不匹配(HTTP/HTTPS 用错)"
	default:
		return StatusError, err.Error()
	}
}

// ---------- TCP ----------

func dialTCP(ctx context.Context, host string, port int, timeout time.Duration) (Status, string) {
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return classifyNetErr(err)
	}
	if conn == nil {
		// 防御：理论上 Go 保证 err==nil 时 conn 非空，但绝不能把无连接判为开放
		return StatusError, "连接异常(未建立连接)"
	}
	conn.Close()
	return StatusOpen, "TCP 握手成功"
}

func scanTCP(ctx context.Context, cfg ScanConfig, port int) ScanResult {
	status, detail := dialTCP(ctx, cfg.Target, port, cfg.Timeout)
	// 仅对"超时/可能过滤"的端口重试，降低公网抖动误报
	for i := 0; i < cfg.Retries && status == StatusFiltered; i++ {
		select {
		case <-ctx.Done():
			return ScanResult{Port: port, Proto: "tcp", Status: StatusClosed, Detail: "已取消"}
		case <-time.After(300 * time.Millisecond):
		}
		status, detail = dialTCP(ctx, cfg.Target, port, cfg.Timeout)
	}
	return ScanResult{Port: port, Proto: "tcp", Status: status, Detail: detail}
}

// ---------- UDP ----------

func scanUDP(ctx context.Context, cfg ScanConfig, port int) ScanResult {
	addr := net.JoinHostPort(cfg.Target, strconv.Itoa(port))
	conn, err := (&net.Dialer{Timeout: cfg.Timeout}).DialContext(ctx, "udp", addr)
	if err != nil {
		st, msg := classifyNetErr(err)
		return ScanResult{Port: port, Proto: "udp", Status: st, Detail: msg}
	}
	defer conn.Close()
	if _, err := conn.Write([]byte{}); err != nil {
		st, msg := classifyNetErr(err)
		return ScanResult{Port: port, Proto: "udp", Status: st, Detail: msg}
	}
	buf := make([]byte, 1024)
	conn.SetReadDeadline(time.Now().Add(cfg.Timeout))
	if _, err := conn.Read(buf); err == nil {
		return ScanResult{Port: port, Proto: "udp", Status: StatusOpen, Detail: "收到 UDP 响应"}
	}
	// UDP 无连接，无响应无法区分"开放但无应答"与"被防火墙过滤"
	return ScanResult{Port: port, Proto: "udp", Status: StatusMaybe, Detail: "open|filtered(可能开放)"}
}

// ---------- URL / HTTP(S) ----------

func buildClient(timeout time.Duration, insecure, followRedirect bool) *http.Client {
	tr := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   timeout,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   20,
		IdleConnTimeout:       90 * time.Second,
	}
	if insecure {
		tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} //nolint:gosec
	}
	client := &http.Client{Transport: tr, Timeout: timeout}
	if !followRedirect {
		client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		}
	}
	return client
}

func portFromURL(raw string) int {
	u, err := url.Parse(raw)
	if err != nil {
		return 0
	}
	if p := u.Port(); p != "" {
		if n, e := strconv.Atoi(p); e == nil {
			return n
		}
	}
	if u.Scheme == "https" {
		return 443
	}
	return 80
}

func probeURL(ctx context.Context, client *http.Client, method, rawURL string) ScanResult {
	port := portFromURL(rawURL)
	req, err := http.NewRequestWithContext(ctx, method, rawURL, nil)
	if err != nil {
		return ScanResult{Port: port, Proto: "http", URL: rawURL, Status: StatusError, Detail: "请求构造失败: " + err.Error()}
	}
	req.Header.Set("User-Agent", "PortScan/1.0")
	req.Header.Set("Accept", "*/*")
	resp, err := client.Do(req)
	if err != nil {
		st, msg := classifyHTTPErr(err)
		return ScanResult{Port: port, Proto: "http", URL: rawURL, Status: st, Detail: msg}
	}
	code := resp.StatusCode
	resp.Body.Close() // 只读响应头，不拉 body
	return ScanResult{
		Port: port, Proto: "http", URL: rawURL,
		Status: StatusOpen, HTTPStatus: code, Detail: fmt.Sprintf("HTTP %d", code),
	}
}

// ---------- 任务构建 ----------

type job struct {
	port   int
	proto  string
	rawURL string
}

func buildJobs(cfg ScanConfig) ([]job, error) {
	var jobs []job
	if cfg.Proto == ProtoURL {
		tmpl := strings.TrimSpace(cfg.URLTemplate)
		if tmpl == "" {
			return nil, fmt.Errorf("URL 模板不能为空")
		}
		if strings.Contains(tmpl, "{port}") {
			ports, err := parsePorts(cfg.PortsExpr)
			if err != nil {
				return nil, err
			}
			for _, p := range ports {
				jobs = append(jobs, job{port: p, proto: "http", rawURL: strings.ReplaceAll(tmpl, "{port}", strconv.Itoa(p))})
			}
		} else {
			if _, err := url.ParseRequestURI(tmpl); err != nil {
				return nil, fmt.Errorf("URL 非法: %w", err)
			}
			jobs = append(jobs, job{port: portFromURL(tmpl), proto: "http", rawURL: tmpl})
		}
		return jobs, nil
	}
	if strings.TrimSpace(cfg.Target) == "" {
		return nil, fmt.Errorf("目标不能为空")
	}
	ports, err := parsePorts(cfg.PortsExpr)
	if err != nil {
		return nil, err
	}
	for _, p := range ports {
		if cfg.Proto == ProtoTCP || cfg.Proto == ProtoBoth {
			jobs = append(jobs, job{port: p, proto: "tcp"})
		}
		if cfg.Proto == ProtoUDP || cfg.Proto == ProtoBoth {
			jobs = append(jobs, job{port: p, proto: "udp"})
		}
	}
	return jobs, nil
}

// ---------- 并发调度 ----------

// RunScan 以 worker pool 并发执行扫描。onProgress / onResult 均在后台协程调用，
// UI 层需自行切回主线程并做节流刷新。
func RunScan(ctx context.Context, cfg ScanConfig, onProgress func(Progress), onResult func(ScanResult)) error {
	jobs, err := buildJobs(cfg)
	if err != nil {
		return err
	}
	if len(jobs) == 0 {
		return fmt.Errorf("没有可扫描的任务")
	}
	concurrency := cfg.Concurrency
	if concurrency < 1 {
		concurrency = 1
	}
	if concurrency > len(jobs) {
		concurrency = len(jobs)
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 2 * time.Second
	}
	if cfg.Method == "" {
		cfg.Method = "GET"
	}

	total := len(jobs)
	jobsCh := make(chan job, total)
	for _, j := range jobs {
		jobsCh <- j
	}
	close(jobsCh)

	client := buildClient(cfg.Timeout, cfg.Insecure, cfg.FollowRedirect)
	var done int64
	start := time.Now()

	calc := func(running bool) Progress {
		d := int(atomic.LoadInt64(&done))
		el := time.Since(start)
		rate := 0.0
		if el.Seconds() > 0 {
			rate = float64(d) / el.Seconds()
		}
		p := Progress{Done: d, Total: total, Rate: rate, Elapsed: el, Running: running}
		if rate > 0 && d > 0 && d < total {
			p.ETA = time.Duration(float64(total-d)/rate) * time.Second
			p.HasETA = true
		}
		return p
	}

	stop := make(chan struct{})
	go func() {
		ticker := time.NewTicker(150 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-stop:
				return
			case <-ticker.C:
				if onProgress != nil {
					onProgress(calc(true))
				}
			}
		}
	}()

	var wg sync.WaitGroup
	for i := 0; i < concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobsCh {
				if ctx.Err() != nil {
					return
				}
				var r ScanResult
				switch j.proto {
				case "tcp":
					r = scanTCP(ctx, cfg, j.port)
				case "udp":
					r = scanUDP(ctx, cfg, j.port)
				case "http":
					r = probeURL(ctx, client, strings.ToUpper(cfg.Method), j.rawURL)
				}
				if onResult != nil {
					onResult(r)
				}
				atomic.AddInt64(&done, 1)
			}
		}()
	}

	wg.Wait()
	close(stop)
	if onProgress != nil {
		onProgress(calc(false))
	}
	return nil
}
