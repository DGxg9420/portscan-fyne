package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/widget"
)

const helpText = `PortScan 使用示例（域名统一脱敏为 example.com）

【模式】
  TCP        : 完整三次握手，确认端口是否开放
  UDP        : 无连接探测，无响应标记为 open|filtered
  TCP+UDP    : 两种协议同时扫
  URL 探测   : 发真实 HTTP(S) 请求看状态码，确认服务可用性最准，推荐优先使用

【端口表达式】
  22,80,443        单端口与列表
  1-1024           连续范围
  6000-6200,8080   混合写法（自动去重、升序）
  1-65535          全端口

【典型场景】
  1. 扫内网常见端口：目标 example.com，端口 22,80,443,3306,6379,8080,8443
  2. 扫一段变端口找服务：模式 URL 探测
     URL 模板 https://example.com:{port}/api
     端口 6000-6200，并发 100，超时 2s
  3. 单 URL 存活确认：URL 模板 https://example.com/health
  4. 证书异常时：勾选"跳过 TLS 证书校验"，超时调到 5s
  5. 用 HEAD 更快 + 跟随重定向：请求方法 HEAD，勾选"跟随重定向"

【参数建议】
  公网域名：并发 50~100，超时 3~5s（过高并发会触发限速导致大面积超时）
  内网固定 IP：并发 500~2000，超时 500ms
  CDN 域名每次解析可能落到不同 IP，结果漂移属正常现象，建议固定 IP 复测或改用 URL 模式

【说明】
  结果列表默认只显示"开放 / 可能开放"的有效项，无效端口仅计入汇总数字。
  超时端口会自动重试一次再判定，降低公网抖动误报。
  请仅对自有或已获授权的目标进行探测。`

func labeled(text string, obj fyne.CanvasObject) fyne.CanvasObject {
	return container.NewVBox(widget.NewLabel(text), obj)
}

func statusText(s Status) string {
	switch s {
	case StatusOpen:
		return "开放"
	case StatusMaybe:
		return "可能开放"
	case StatusFiltered:
		return "过滤/超时"
	case StatusClosed:
		return "关闭"
	default:
		return "错误"
	}
}

func formatLine(r ScanResult) string {
	if r.URL != "" {
		return fmt.Sprintf("[%s] %s  %s", strings.ToUpper(r.Proto), r.URL, r.Detail)
	}
	return fmt.Sprintf("[%s] %-5d  %-8s  %s", strings.ToUpper(r.Proto), r.Port, statusText(r.Status), r.Detail)
}

func pct(done, total int) float64 {
	if total == 0 {
		return 0
	}
	return float64(done) / float64(total) * 100
}

func readConfig(
	target, ports, mode, urlTmpl, method string,
	conc, timeoutStr, retry string,
	insecure, follow bool,
) (ScanConfig, error) {
	c := ScanConfig{
		Target:         strings.TrimSpace(target),
		PortsExpr:      strings.TrimSpace(ports),
		URLTemplate:    strings.TrimSpace(urlTmpl),
		Method:         strings.ToUpper(strings.TrimSpace(method)),
		Insecure:       insecure,
		FollowRedirect: follow,
	}
	switch mode {
	case "TCP":
		c.Proto = ProtoTCP
	case "UDP":
		c.Proto = ProtoUDP
	case "TCP+UDP":
		c.Proto = ProtoBoth
	case "URL 探测":
		c.Proto = ProtoURL
	default:
		return c, fmt.Errorf("请选择扫描模式")
	}
	n, err := strconv.Atoi(strings.TrimSpace(conc))
	if err != nil || n < 1 {
		return c, fmt.Errorf("并发数必须是正整数")
	}
	c.Concurrency = n
	t, err := time.ParseDuration(strings.TrimSpace(timeoutStr))
	if err != nil || t <= 0 {
		return c, fmt.Errorf("超时格式错误，可填 2s / 500ms / 1m")
	}
	c.Timeout = t
	r, err := strconv.Atoi(strings.TrimSpace(retry))
	if err != nil || r < 0 || r > 3 {
		return c, fmt.Errorf("超时重试次数需为 0~3")
	}
	c.Retries = r
	if c.Proto != ProtoURL && c.Target == "" {
		return c, fmt.Errorf("请填写目标 IP 或域名")
	}
	if c.Proto == ProtoURL && c.URLTemplate == "" {
		return c, fmt.Errorf("URL 模式请填写 URL 模板")
	}
	if c.Method == "" {
		c.Method = "GET"
	}
	return c, nil
}

func buildUI(win fyne.Window) fyne.CanvasObject {
	// ---------- 配置控件 ----------
	target := widget.NewEntry()
	target.SetPlaceHolder("IP 或域名，如 example.com")

	portExpr := widget.NewEntry()
	portExpr.SetText("1-1024")

	urlTmpl := widget.NewEntry()
	urlTmpl.SetPlaceHolder("https://example.com:{port}/api")
	urlTmpl.Disable()

	method := widget.NewSelect([]string{"GET", "HEAD"}, func(string) {})
	method.SetSelected("GET")
	method.Disable()

	concurrency := widget.NewEntry()
	concurrency.SetText("200")
	timeoutEntry := widget.NewEntry()
	timeoutEntry.SetText("2s")
	retryEntry := widget.NewEntry()
	retryEntry.SetText("1")
	insecure := widget.NewCheck("跳过 TLS 证书校验（仅证书异常时勾选）", nil)
	follow := widget.NewCheck("跟随重定向（默认不跟随，保留真实 3xx）", nil)
	showErr := widget.NewCheck("结果列表显示错误项", nil)

	mode := widget.NewRadioGroup([]string{"TCP", "UDP", "TCP+UDP", "URL 探测"}, func(s string) {
		if s == "URL 探测" {
			urlTmpl.Enable()
			method.Enable()
			insecure.Enable()
			follow.Enable()
		} else {
			urlTmpl.Disable()
			method.Disable()
			insecure.Disable()
			follow.Disable()
		}
	})
	mode.SetSelected("TCP")
	insecure.Disable()
	follow.Disable()

	preset := widget.NewSelect([]string{"自定义", "常用端口", "1-1024", "全端口 1-65535", "6000-6200"}, func(s string) {
		switch s {
		case "常用端口":
			portExpr.SetText("22,80,443,3306,6379,8080,8443")
		case "1-1024":
			portExpr.SetText("1-1024")
		case "全端口 1-65535":
			portExpr.SetText("1-65535")
		case "6000-6200":
			portExpr.SetText("6000-6200")
		}
	})

	// ---------- 结果与进度控件 ----------
	var results []ScanResult
	var pending []ScanResult
	var pendingMu sync.Mutex
	var cntOpen, cntMaybe, cntFiltered, cntClosed, cntErr int
	var cancelCtx context.CancelFunc
	var running bool

	resultList := widget.NewList(
		func() int { return len(results) },
		func() fyne.CanvasObject {
			l := widget.NewLabel("")
			l.Wrapping = fyne.TextTruncate
			return l
		},
		func(id widget.ListItemID, obj fyne.CanvasObject) {
			l := obj.(*widget.Label)
			r := results[id]
			l.SetText(formatLine(r))
			switch r.Status {
			case StatusOpen:
				l.Importance = widget.SuccessImportance
			case StatusMaybe:
				l.Importance = widget.WarningImportance
			case StatusError:
				l.Importance = widget.DangerImportance
			default:
				l.Importance = widget.MediumImportance
			}
			l.Refresh()
		},
	)

	progressBar := widget.NewProgressBar()
	progressLabel := widget.NewLabel("就绪")
	summary := widget.NewLabel("尚未开始扫描")
	hint := widget.NewLabel("提示：域名可能解析到多个 IP，结果可能不稳定；确认服务可用性建议用 URL 探测模式，或固定 IP 复测。")
	hint.Wrapping = fyne.TextWrapWord
	hint.Importance = widget.LowImportance

	// 把后台协程攒下的结果批量刷到 UI（必须在主线程调用）
	flush := func() {
		pendingMu.Lock()
		batch := pending
		pending = nil
		pendingMu.Unlock()
		if len(batch) == 0 {
			return
		}
		for _, r := range batch {
			switch r.Status {
			case StatusOpen:
				cntOpen++
			case StatusMaybe:
				cntMaybe++
			case StatusFiltered:
				cntFiltered++
			case StatusClosed:
				cntClosed++
			case StatusError:
				cntErr++
			}
			// 只展示有效项；错误项按需展开
			if r.Status == StatusOpen || r.Status == StatusMaybe || (showErr.Checked && r.Status == StatusError) {
				results = append(results, r)
			}
		}
		resultList.Refresh()
		summary.SetText(fmt.Sprintf("开放 %d · 可能开放 %d · 过滤/超时 %d · 关闭 %d · 错误 %d",
			cntOpen, cntMaybe, cntFiltered, cntClosed, cntErr))
	}

	onProgress := func(p Progress) {
		fyne.Do(func() {
			flush()
			if p.Total > 0 {
				progressBar.SetValue(float64(p.Done) / float64(p.Total))
			}
			eta := "计算中"
			if !p.Running {
				eta = "完成"
			} else if p.HasETA {
				eta = p.ETA.Round(time.Millisecond).String()
			}
			progressLabel.SetText(fmt.Sprintf(
				"进度 %d/%d (%.1f%%) · 速率 %.0f/s · 已耗时 %s · 预计剩余 %s",
				p.Done, p.Total, pct(p.Done, p.Total), p.Rate,
				p.Elapsed.Round(time.Millisecond), eta))
		})
	}

	onResult := func(r ScanResult) {
		pendingMu.Lock()
		pending = append(pending, r)
		pendingMu.Unlock()
	}

	// ---------- 按钮 ----------
	startBtn := widget.NewButton("开始扫描", nil)
	startBtn.Importance = widget.HighImportance
	cancelBtn := widget.NewButton("取消", nil)
	cancelBtn.Disable()
	exportBtn := widget.NewButton("导出 JSON", nil)
	exportBtn.Disable()
	helpBtn := widget.NewButton("帮助 / 示例", nil)

	startBtn.OnTapped = func() {
		if running {
			return
		}
		cfg, err := readConfig(
			target.Text, portExpr.Text, mode.Selected, urlTmpl.Text, method.Selected,
			concurrency.Text, timeoutEntry.Text, retryEntry.Text,
			insecure.Checked, follow.Checked,
		)
		if err != nil {
			dialog.ShowError(err, win)
			return
		}
		ctx, cancel := context.WithCancel(context.Background())
		cancelCtx = cancel
		running = true
		startBtn.Disable()
		cancelBtn.Enable()
		exportBtn.Disable()
		results = nil
		resultList.Refresh()
		cntOpen, cntMaybe, cntFiltered, cntClosed, cntErr = 0, 0, 0, 0, 0
		summary.SetText("扫描中…")
		progressBar.SetValue(0)
		progressLabel.SetText("扫描中…")
		pendingMu.Lock()
		pending = nil
		pendingMu.Unlock()

		go func() {
			err := RunScan(ctx, cfg, onProgress, onResult)
			fyne.Do(func() {
				flush()
				running = false
				cancelCtx = nil
				startBtn.Enable()
				cancelBtn.Disable()
				exportBtn.Enable()
				if err != nil {
					dialog.ShowError(err, win)
					progressLabel.SetText("配置错误")
					return
				}
				progressBar.SetValue(1)
			})
		}()
	}

	cancelBtn.OnTapped = func() {
		if cancelCtx != nil {
			cancelCtx()
			progressLabel.SetText("正在取消…")
		}
	}

	exportBtn.OnTapped = func() {
		if len(results) == 0 {
			dialog.ShowInformation("导出", "没有可导出的结果", win)
			return
		}
		doc := struct {
			ExportedAt string       `json:"exported_at"`
			Count      int          `json:"count"`
			Results    []ScanResult `json:"results"`
		}{
			ExportedAt: time.Now().Format(time.RFC3339),
			Count:      len(results),
			Results:    results,
		}
		d := dialog.NewFileSave(func(wc fyne.URIWriteCloser, err error) {
			if err != nil {
				dialog.ShowError(err, win)
				return
			}
			if wc == nil {
				return
			}
			defer wc.Close()
			enc := json.NewEncoder(wc)
			enc.SetIndent("", "  ")
			if err := enc.Encode(doc); err != nil {
				dialog.ShowError(err, win)
				return
			}
			dialog.ShowInformation("导出", fmt.Sprintf("已导出 %d 条结果", len(results)), win)
		}, win)
		d.SetFileName("portscan-result.json")
		d.Show()
	}

	helpBtn.OnTapped = func() {
		lbl := widget.NewLabel(helpText)
		lbl.Wrapping = fyne.TextWrapWord
		d := dialog.NewCustom("帮助 / 示例（域名已脱敏）", "关闭", container.NewScroll(lbl), win)
		d.Show()
	}

	// ---------- 布局 ----------
	basic := widget.NewForm(
		widget.NewFormItem("目标", target),
		widget.NewFormItem("扫描模式", mode),
		widget.NewFormItem("端口表达式", container.NewGridWithColumns(2, portExpr, preset)),
		widget.NewFormItem("URL 模板", urlTmpl),
	)
	advanced := widget.NewAccordion(
		widget.NewAccordionItem("高级参数", container.NewVBox(
			container.NewGridWithColumns(2,
				labeled("并发数", concurrency),
				labeled("单端口超时", timeoutEntry),
			),
			container.NewGridWithColumns(2,
				labeled("超时重试次数", retryEntry),
				labeled("URL 请求方法", method),
			),
			insecure,
			follow,
			showErr,
		)),
	)

	buttons := container.NewGridWithColumns(2, startBtn, cancelBtn, exportBtn, helpBtn)
	progressCard := widget.NewCard("进度", "", container.NewVBox(
		progressBar, progressLabel, widget.NewSeparator(), summary, hint,
	))

	top := container.NewVBox(basic, advanced, buttons, widget.NewSeparator(), progressCard)
	topScroll := container.NewScroll(top)

	resultPane := container.NewBorder(
		widget.NewLabel("结果（仅显示有效项）"), nil, nil, nil, resultList,
	)

	split := container.NewVSplit(topScroll, resultPane)
	split.Offset = 0.58
	return split
}
