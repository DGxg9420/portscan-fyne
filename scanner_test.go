package main

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"sync"
	"testing"
	"time"
)

// ---------- 端口表达式 ----------

func TestParsePorts(t *testing.T) {
	cases := []struct {
		expr string
		want int
	}{
		{"1-1024", 1024},
		{"22,80,443", 3},
		{"6000-6200,8080", 202},
		{"1-65535", 65535},
		{" 80 , 22 , 22 ", 2},
		{"1-10,5-15", 15},
		{"8080", 1},
	}
	for _, c := range cases {
		got, err := parsePorts(c.expr)
		if err != nil {
			t.Fatalf("parsePorts(%q) 出错: %v", c.expr, err)
		}
		if len(got) != c.want {
			t.Fatalf("parsePorts(%q) 得到 %d 个端口, 期望 %d", c.expr, len(got), c.want)
		}
		// 升序 + 去重 + 合法范围
		for i, p := range got {
			if p < 1 || p > 65535 {
				t.Fatalf("parsePorts(%q) 产出非法端口 %d", c.expr, p)
			}
			if i > 0 && got[i-1] >= p {
				t.Fatalf("parsePorts(%q) 未升序去重: %d >= %d", c.expr, got[i-1], p)
			}
		}
	}
}

func TestParsePortsInvalid(t *testing.T) {
	for _, expr := range []string{"0", "65536", "1-65536", "abc", "80-79", "1-", "-1", "1-2-3", "80,abc"} {
		if _, err := parsePorts(expr); err == nil {
			t.Fatalf("parsePorts(%q) 应当报错但没有", expr)
		}
	}
}

func TestParsePortsRangeContents(t *testing.T) {
	got, err := parsePorts("1-10")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 10 {
		t.Fatalf("1-10 应有 10 个端口, 得到 %d", len(got))
	}
	if got[0] != 1 || got[9] != 10 {
		t.Fatalf("1-10 边界错误: %v", got)
	}
}

// ---------- 错误分类：失败绝不能判为 open ----------

func TestClassifyNetErrNeverOpen(t *testing.T) {
	errs := []error{
		fmt.Errorf("dial tcp 127.0.0.1:22: connect: connection refused"),
		fmt.Errorf("dial tcp 10.255.255.1:22: i/o timeout"),
		fmt.Errorf("dial tcp: lookup nope.invalid: no such host"),
		fmt.Errorf("dial tcp 192.0.2.1:22: network is unreachable"),
		fmt.Errorf("dial tcp 192.0.2.1:22: no route to host"),
		fmt.Errorf("weird error"),
		context.Canceled,
		&net.OpError{Op: "dial", Net: "tcp", Err: &timeoutErr{}},
	}
	for _, e := range errs {
		st, _ := classifyNetErr(e)
		if st == StatusOpen {
			t.Fatalf("classifyNetErr(%v) 误判为 open", e)
		}
	}
}

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

func TestClassifyNetErrRefused(t *testing.T) {
	st, _ := classifyNetErr(fmt.Errorf("dial tcp 127.0.0.1:1: connect: connection refused"))
	if st != StatusClosed {
		t.Fatalf("connection refused 应判 closed, 得到 %s", st)
	}
}

func TestClassifyNetErrTimeout(t *testing.T) {
	st, _ := classifyNetErr(&net.OpError{Op: "dial", Net: "tcp", Err: &timeoutErr{}})
	if st != StatusFiltered {
		t.Fatalf("timeout 应判 filtered, 得到 %s", st)
	}
}

// ---------- TCP ----------

func TestScanTCPClosedPortsNotOpen(t *testing.T) {
	// 在本机开一个真实监听，只有它是 open，其余端口必须 closed
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip("无法绑定本地端口:", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()

	openPort := ln.Addr().(*net.TCPAddr).Port
	cfg := ScanConfig{
		Target:      "127.0.0.1",
		PortsExpr:   fmt.Sprintf("1-1000,%d", openPort),
		Proto:       ProtoTCP,
		Concurrency: 100,
		Timeout:     300 * time.Millisecond,
	}

	var mu sync.Mutex
	open := map[int]bool{}
	counts := map[Status]int{}
	total := 0
	err = RunScan(context.Background(), cfg, nil, func(r ScanResult) {
		mu.Lock()
		defer mu.Unlock()
		total++
		counts[r.Status]++
		if r.Status == StatusOpen {
			open[r.Port] = true
		}
	})
	if err != nil {
		t.Fatal(err)
	}

	if total != 1001 {
		t.Fatalf("应产出 1001 个结果, 得到 %d", total)
	}
	if len(open) != 1 || !open[openPort] {
		t.Fatalf("只应开放端口 %d, 实际 open=%v (counts=%v)", openPort, keys(open), counts)
	}
	if counts[StatusOpen] != 1 {
		t.Fatalf("open 计数应为 1, 得到 %d", counts[StatusOpen])
	}
}

func TestScanTCPFullyClosedRange(t *testing.T) {
	// 选一段几乎肯定没人监听的端口；不应有任何 open
	cfg := ScanConfig{
		Target:      "127.0.0.1",
		PortsExpr:   "30000-30100",
		Proto:       ProtoTCP,
		Concurrency: 50,
		Timeout:     200 * time.Millisecond,
	}
	var mu sync.Mutex
	opens := []int{}
	total := 0
	if err := RunScan(context.Background(), cfg, nil, func(r ScanResult) {
		mu.Lock()
		defer mu.Unlock()
		total++
		if r.Status == StatusOpen {
			opens = append(opens, r.Port)
		}
	}); err != nil {
		t.Fatal(err)
	}
	if total != 101 {
		t.Fatalf("应产出 101 个结果, 得到 %d", total)
	}
	if len(opens) != 0 {
		t.Fatalf("空闲端口不应有 open: %v", opens)
	}
}

func keys(m map[int]bool) []int {
	out := []int{}
	for k := range m {
		out = append(out, k)
	}
	return out
}

// ---------- UDP ----------

func TestScanUDP(t *testing.T) {
	// 回显式 UDP 监听：收到什么就回什么 → open
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skip("无法绑定 UDP 端口:", err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 1024)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			pc.WriteTo(buf[:n], addr)
		}
	}()

	openPort := pc.LocalAddr().(*net.UDPAddr).Port
	cfg := ScanConfig{
		Target:      "127.0.0.1",
		PortsExpr:   fmt.Sprintf("1-50,%d", openPort),
		Proto:       ProtoUDP,
		Concurrency: 50,
		Timeout:     200 * time.Millisecond,
	}

	var mu sync.Mutex
	counts := map[Status]int{}
	var openList []int
	if err := RunScan(context.Background(), cfg, nil, func(r ScanResult) {
		mu.Lock()
		defer mu.Unlock()
		counts[r.Status]++
		if r.Status == StatusOpen {
			openList = append(openList, r.Port)
		}
	}); err != nil {
		t.Fatal(err)
	}

	if counts[StatusOpen] != 1 || len(openList) != 1 || openList[0] != openPort {
		t.Fatalf("只应有一个 open UDP 端口 %d, 实际 %v (counts=%v)", openPort, openList, counts)
	}
	// 无响应的 UDP 不是 closed，而是 open|filtered(maybe)
	if counts[StatusMaybe] != 50 {
		t.Fatalf("无响应端口应为 maybe, 得到 %v", counts)
	}
}

func TestScanUDPNoResponseIsMaybeNotOpen(t *testing.T) {
	cfg := ScanConfig{Target: "127.0.0.1", PortsExpr: "1-10", Proto: ProtoUDP, Concurrency: 10, Timeout: 100 * time.Millisecond}
	var mu sync.Mutex
	opens := 0
	counts := map[Status]int{}
	if err := RunScan(context.Background(), cfg, nil, func(r ScanResult) {
		mu.Lock()
		defer mu.Unlock()
		counts[r.Status]++
		if r.Status == StatusOpen {
			opens++
		}
	}); err != nil {
		t.Fatal(err)
	}
	if opens != 0 {
		t.Fatalf("无响应 UDP 不应 open, 得到 %d", opens)
	}
	if counts[StatusMaybe] != 10 {
		t.Fatalf("无响应应为 maybe, 得到 %v", counts)
	}
}

// ---------- URL / HTTP(S) ----------

func TestProbeURL(t *testing.T) {
	// 200 服务
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("ok"))
	}))
	defer srv.Close()

	client := buildClient(2*time.Second, false, false)
	r := probeURL(context.Background(), client, "GET", srv.URL)
	if r.Status != StatusOpen || r.HTTPStatus != 200 {
		t.Fatalf("200 应 open, 得到 %s http=%d", r.Status, r.HTTPStatus)
	}

	// 3xx（不跟随重定向）：仍然 open，但保留真实状态码
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/x", http.StatusFound)
	}))
	defer redir.Close()
	r = probeURL(context.Background(), client, "GET", redir.URL)
	if r.Status != StatusOpen || r.HTTPStatus != http.StatusFound {
		t.Fatalf("3xx 不跟随应 open+302, 得到 %s http=%d", r.Status, r.HTTPStatus)
	}

	// 4xx/5xx：服务在，HTTP 状态非 2xx，仍然 open
	errSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer errSrv.Close()
	r = probeURL(context.Background(), client, "GET", errSrv.URL)
	if r.Status != StatusOpen || r.HTTPStatus != 500 {
		t.Fatalf("5xx 仍算服务存在(open), 得到 %s http=%d", r.Status, r.HTTPStatus)
	}
}

func TestProbeURLClosedPortNotOpen(t *testing.T) {
	client := buildClient(time.Second, false, false)
	r := probeURL(context.Background(), client, "GET", "http://127.0.0.1:1/")
	if r.Status == StatusOpen {
		t.Fatalf("无监听端口不应 open, 得到 %s %s", r.Status, r.Detail)
	}
}

func TestProbeURLBadURL(t *testing.T) {
	client := buildClient(time.Second, false, false)
	r := probeURL(context.Background(), client, "GET", "http://[::1]:badport/")
	if r.Status == StatusOpen {
		t.Fatal("非法 URL 不应 open")
	}
	if r.Status != StatusError {
		t.Fatalf("非法 URL 应 error, 得到 %s", r.Status)
	}
}

func TestPortFromURL(t *testing.T) {
	cases := map[string]int{
		"http://example.com/":       80,
		"https://example.com/":      443,
		"http://example.com:8080/x": 8080,
		"https://example.com:8443/": 8443,
		"http://127.0.0.1:3000/api": 3000,
	}
	for in, want := range cases {
		if got := portFromURL(in); got != want {
			t.Fatalf("portFromURL(%q)=%d 期望 %d", in, got, want)
		}
	}
}

func TestURLModeWithPortTemplate(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())

	cfg := ScanConfig{
		Proto: ProtoURL,
		// {port} 用于替换 URL 里的端口，而不是路径！
		URLTemplate: "http://127.0.0.1:{port}/",
		PortsExpr:   strconv.Itoa(port) + ",1", // 一个可达 + 一个不可达端口
		Method:      "GET",
		Timeout:     500 * time.Millisecond,
		Concurrency: 4,
	}
	var mu sync.Mutex
	counts := map[Status]int{}
	if err := RunScan(context.Background(), cfg, nil, func(r ScanResult) {
		mu.Lock()
		defer mu.Unlock()
		counts[r.Status]++
	}); err != nil {
		t.Fatal(err)
	}
	if counts[StatusOpen] != 1 {
		t.Fatalf("只应有 1 个 open, 得到 %v", counts)
	}
	if counts[StatusOpen]+counts[StatusClosed]+counts[StatusError]+counts[StatusFiltered] != 2 {
		t.Fatalf("应有 2 个结果, 得到 %v", counts)
	}
}

// ---------- 任务构建 ----------

func TestBuildJobs(t *testing.T) {
	jobs, err := buildJobs(ScanConfig{Target: "127.0.0.1", PortsExpr: "80,443", Proto: ProtoBoth})
	if err != nil {
		t.Fatal(err)
	}
	if len(jobs) != 4 {
		t.Fatalf("TCP+UDP 双端口应 4 个任务, 得到 %d", len(jobs))
	}
	tcp, udp := 0, 0
	for _, j := range jobs {
		switch j.proto {
		case "tcp":
			tcp++
		case "udp":
			udp++
		}
	}
	if tcp != 2 || udp != 2 {
		t.Fatalf("tcp=%d udp=%d", tcp, udp)
	}
}

func TestBuildJobsTargetRequired(t *testing.T) {
	if _, err := buildJobs(ScanConfig{Target: "", PortsExpr: "80", Proto: ProtoTCP}); err == nil {
		t.Fatal("空目标应报错")
	}
}

func TestRunScanInvalidPorts(t *testing.T) {
	err := RunScan(context.Background(), ScanConfig{Target: "127.0.0.1", PortsExpr: "abc", Proto: ProtoTCP}, nil, nil)
	if err == nil {
		t.Fatal("非法端口表达式应报错")
	}
}

func TestRunScanCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := RunScan(ctx, ScanConfig{Target: "127.0.0.1", PortsExpr: "1-1000", Proto: ProtoTCP, Concurrency: 10, Timeout: 100 * time.Millisecond}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
}

// ---------- 进度 ----------

func TestProgressTotals(t *testing.T) {
	cfg := ScanConfig{Target: "127.0.0.1", PortsExpr: "1-20", Proto: ProtoTCP, Concurrency: 4, Timeout: 50 * time.Millisecond}
	var mu sync.Mutex
	var last Progress
	doneCnt := 0
	if err := RunScan(context.Background(), cfg, func(p Progress) {
		mu.Lock()
		defer mu.Unlock()
		last = p
	}, func(r ScanResult) {
		mu.Lock()
		defer mu.Unlock()
		doneCnt++
	}); err != nil {
		t.Fatal(err)
	}
	if last.Total != 20 {
		t.Fatalf("Total 应为 20, 得到 %d", last.Total)
	}
	if last.Running {
		t.Fatal("结束时 Running 应为 false")
	}
	if doneCnt != 20 {
		t.Fatalf("onResult 应调用 20 次, 得到 %d", doneCnt)
	}
}
