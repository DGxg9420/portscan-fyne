package main

import (
	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/app"
)

func main() {
	a := app.NewWithID("com.example.portscan")
	w := a.NewWindow("PortScan · 端口扫描器")
	w.Resize(fyne.NewSize(880, 680))
	w.SetContent(buildUI(w))
	w.ShowAndRun()
}
