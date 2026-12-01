// lngui — окошко для маршрута прыжков в Life in Nature.
//
// Программа поднимает локальный релей NVDA Remote и веб-интерфейс:
//
//	«Подключиться» — открывает nvdaremote://localhost:6380?key=КЛЮЧ&mode=slave,
//	                 NVDA на этой же машине цепляется к релею как slave;
//	«Старт»        — 10 секунд пикает 440 Гц по 50 мс, на последней секунде
//	                 880 Гц 500 мс, затем проигрывает маршрут;
//	потеря фокуса окна игры → мгновенная остановка;
//	после первой части — снова отсчёт 10 секунд и вторая часть.
package main

import (
	_ "embed"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	nvda "github.com/denizsincar29/nvda_remote_go"
)

//go:embed ui.html
var uiHTML []byte

type app struct {
	mu sync.Mutex

	relay   *relay
	relayCh string
	client  *nvda.NVDARemoteClient
	clients []ClientInfo

	state  string // idle | countdown | running | stopped | done | error
	status string
	step   string

	channel     string
	windowTitle string
	scriptPath  string
	relayPort   string

	stopFlag atomic.Bool
	running  bool
}

func main() {
	uiAddr := flag.String("ui", "127.0.0.1:8088", "адрес веб-интерфейса")
	relayAddr := flag.String("relay", "127.0.0.1:6380", "адрес локального релея")
	channel := flag.String("channel", "9997", "ключ (канал) NVDA Remote")
	scriptPath := flag.String("script", "", "файл маршрута (по умолчанию jumps.txt рядом с программой)")
	windowTitle := flag.String("window", "Life in Nature", "часть заголовка окна игры")
	openBrowser := flag.Bool("open", true, "открыть браузер при старте")
	flag.Parse()

	if *scriptPath == "" {
		dir, err := os.Executable()
		if err != nil {
			dir = "."
		}
		*scriptPath = filepath.Join(filepath.Dir(dir), "jumps.txt")
	}

	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))

	a := &app{
		state:       "idle",
		status:      "Готово. Нажмите «Подключиться», затем «Старт».",
		channel:     *channel,
		windowTitle: *windowTitle,
		scriptPath:  *scriptPath,
		relayPort:   strings.Split(*relayAddr, ":")[1],
	}

	if err := a.startRelay(*relayAddr, logger); err != nil {
		fmt.Fprintln(os.Stderr, "релей:", err)
		os.Exit(1)
	}
	fmt.Printf("Релей: %s, ключ %q\nИнтерфейс: http://%s\nМаршрут: %s\n", *relayAddr, a.channel, *uiAddr, a.scriptPath)

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write(uiHTML)
	})
	mux.HandleFunc("/api/status", a.handleStatus)
	mux.HandleFunc("/api/connect", a.handleConnect)
	mux.HandleFunc("/api/start", a.handleStart)
	mux.HandleFunc("/api/stop", a.handleStop)

	if *openBrowser {
		go func() {
			time.Sleep(300 * time.Millisecond)
			openURL("http://" + *uiAddr + "/")
		}()
	}
	if err := http.ListenAndServe(*uiAddr, mux); err != nil {
		fmt.Fprintln(os.Stderr, "интерфейс:", err)
		os.Exit(1)
	}
}

func openURL(u string) {
	switch runtime.GOOS {
	case "windows":
		exec.Command("rundll32", "url.dll,FileProtocolHandler", u).Start()
	case "darwin":
		exec.Command("open", u).Start()
	default:
		exec.Command("xdg-open", u).Start()
	}
}

// ---------------------------------------------------------------- релей ----

func (a *app) startRelay(addr string, logger *slog.Logger) error {
	r, err := newRelay(addr, a.channel, logger)
	if err != nil {
		return err
	}
	r.onClients = func(list []ClientInfo) {
		a.mu.Lock()
		a.clients = list
		a.mu.Unlock()
	}
	a.relay = r
	a.relayCh = a.channel
	return a.connectSelf()
}

// connectSelf подключает саму программу как master к своему же релею.
func (a *app) connectSelf() error {
	c, err := nvda.NewClient("127.0.0.1", a.relayPort, a.channel, "master",
		slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn})))
	if err != nil {
		return err
	}
	a.mu.Lock()
	a.client = c
	a.mu.Unlock()
	return nil
}

func (a *app) hasSlave() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, c := range a.clients {
		if c.Kind == "slave" {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------- HTTP -----

type statusResp struct {
	State       string       `json:"state"`
	Status      string       `json:"status"`
	Step        string       `json:"step"`
	Channel     string       `json:"channel"`
	WindowTitle string       `json:"window"`
	Script      string       `json:"script"`
	Clients     []ClientInfo `json:"clients"`
}

func (a *app) handleStatus(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	resp := statusResp{
		State: a.state, Status: a.status, Step: a.step,
		Channel: a.channel, WindowTitle: a.windowTitle, Script: a.scriptPath,
		Clients: append([]ClientInfo(nil), a.clients...),
	}
	a.mu.Unlock()
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	json.NewEncoder(w).Encode(resp)
}

func (a *app) handleConnect(w http.ResponseWriter, r *http.Request) {
	key := r.URL.Query().Get("key")
	if key == "" {
		a.mu.Lock()
		key = a.channel
		a.mu.Unlock()
	}
	u := fmt.Sprintf("nvdaremote://localhost:%s?key=%s&mode=slave", a.relayPort, key)
	a.setStatus(fmt.Sprintf("Открываю NVDA Remote: %s — подтвердите подключение в NVDA.", u))
	http.Redirect(w, r, u, http.StatusFound)
}

func (a *app) handleStart(w http.ResponseWriter, r *http.Request) {
	if err := a.start(); err != nil {
		w.WriteHeader(http.StatusConflict)
		fmt.Fprint(w, err.Error())
		return
	}
	fmt.Fprint(w, "ok")
}

func (a *app) handleStop(w http.ResponseWriter, r *http.Request) {
	a.stop("Остановлено вручную.")
	fmt.Fprint(w, "ok")
}

func (a *app) setStatus(s string) {
	a.mu.Lock()
	a.status = s
	a.mu.Unlock()
}

func (a *app) setState(state, status string) {
	a.mu.Lock()
	a.state, a.status = state, status
	a.mu.Unlock()
}

// ---------------------------------------------------------------- запуск ---

func (a *app) start() error {
	a.mu.Lock()
	if a.running {
		a.mu.Unlock()
		return fmt.Errorf("уже выполняется")
	}
	a.mu.Unlock()

	if !a.hasSlave() {
		return fmt.Errorf("NVDA не подключена: нажмите «Подключиться» и подтвердите подключение в NVDA")
	}

	sc, err := loadScript(a.scriptPath)
	if err != nil {
		return fmt.Errorf("маршрут: %w", err)
	}

	a.stopFlag.Store(false)
	a.mu.Lock()
	a.running = true
	a.mu.Unlock()

	go a.sequence(sc)
	return nil
}

func (a *app) sequence(sc *script) {
	defer func() {
		a.mu.Lock()
		a.running = false
		a.mu.Unlock()
	}()

	r := newRunner(a.client)
	r.cancelled = func() bool { return a.stopFlag.Load() }
	r.onStep = func(raw string) {
		a.mu.Lock()
		a.step = raw
		a.mu.Unlock()
	}

	if !a.countdown("Первая часть") {
		return
	}
	a.setState("running", "Играю первую часть.")
	go a.watchFocus()
	if err := r.run(sc.part1); err != nil {
		a.finish(err)
		return
	}

	if !a.countdown("Вторая часть") {
		return
	}
	a.setState("running", "Играю вторую часть.")
	go a.watchFocus()
	if err := r.run(sc.part2); err != nil {
		a.finish(err)
		return
	}
	a.setState("done", "Маршрут пройден.")
}

func (a *app) finish(err error) {
	if err == errCancelled {
		a.setState("stopped", "Остановлено: фокус ушёл с окна игры.")
		beep(220, 400)
		return
	}
	a.setState("error", "Ошибка: "+err.Error())
	beep(220, 400)
}

// countdown: 10 секунд по одному пику в секунду (440 Гц, 50 мс),
// на последней секунде — 880 Гц 500 мс.
func (a *app) countdown(what string) bool {
	const seconds = 10
	for i := 1; i <= seconds; i++ {
		if a.stopFlag.Load() {
			a.setState("stopped", "Остановлено до старта.")
			return false
		}
		a.setState("countdown", fmt.Sprintf("%s через %d c. Переключитесь в игру.", what, seconds-i+1))
		if i == seconds {
			beep(880, 500)
			if !a.sleep(time.Second) {
				return false
			}
		} else {
			beep(440, 50)
			if !a.sleep(time.Second) {
				return false
			}
		}
	}
	return true
}

func (a *app) sleep(d time.Duration) bool {
	const slice = 50 * time.Millisecond
	for d > 0 {
		if a.stopFlag.Load() {
			return false
		}
		s := slice
		if d < s {
			s = d
		}
		time.Sleep(s)
		d -= s
	}
	return true
}

// watchFocus следит, что игра в фокусе; иначе — стоп.
func (a *app) watchFocus() {
	a.mu.Lock()
	want := strings.ToLower(strings.TrimSpace(a.windowTitle))
	a.mu.Unlock()
	if want == "" {
		return
	}
	for {
		time.Sleep(150 * time.Millisecond)
		a.mu.Lock()
		running := a.running && a.state == "running"
		a.mu.Unlock()
		if !running {
			return
		}
		title := foregroundTitle()
		if title == "" {
			continue // не-Windows: проверять нечего
		}
		if !strings.Contains(strings.ToLower(title), want) {
			a.stop("Остановлено: фокус ушёл с окна игры (" + title + ").")
			return
		}
	}
}

func (a *app) stop(reason string) {
	a.stopFlag.Store(true)
	a.setState("stopped", reason)
}
