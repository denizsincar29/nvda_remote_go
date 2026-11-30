// Команда nvscript: подключается к NVDA Remote как master, ждёт клиента,
// проверяет пинг и проигрывает скрипт нажатий из текстового файла.
//
// Формат скрипта (построчно):
//
//	# комментарий
//	pause                  — остановиться и ждать Enter
//	wait 500               — пауза 500 мс
//	key ctrl+shift+t       — нажать комбинацию (то же, что keystroke)
//	type привет            — напечатать строку по символам
//	say текст              — отправить текст в речь клиента
//	enter                  — строка без команды считается нажатием клавиши
//
// Всё до первого pause — часть 1, всё после — часть 2.
package main

import (
	"bufio"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"time"

	nvda "github.com/denizsincar29/nvda_remote_go"
)

type line struct {
	num  int
	kind string // key, type, wait, say, pause
	arg  string
	raw  string
}

func main() {
	host := flag.String("host", "nvdaremote.com", "сервер NVDA Remote")
	port := flag.String("port", "6837", "порт сервера")
	channel := flag.String("channel", "", "канал (обязательно)")
	scriptPath := flag.String("script", "", "файл скрипта (обязательно)")
	timeout := flag.Duration("timeout", 10*time.Minute, "сколько ждать подключения клиента")
	delay := flag.Duration("delay", 350*time.Millisecond, "задержка между командами по умолчанию")
	noPing := flag.Bool("no-ping", false, "не проверять пинг клиента")
	dry := flag.Bool("dry-run", false, "только показать команды, ничего не нажимать")
	skipStart := flag.Bool("start", false, "не ждать Enter перед частью 1")
	verbose := flag.Bool("v", false, "подробный лог протокола")
	flag.Parse()

	if *channel == "" || *scriptPath == "" {
		fmt.Fprintln(os.Stderr, "нужны -channel и -script")
		flag.Usage()
		os.Exit(2)
	}

	lvl := slog.LevelWarn
	if *verbose {
		lvl = slog.LevelDebug
	}
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: lvl}))

	part1, part2, err := loadScript(*scriptPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "скрипт:", err)
		os.Exit(1)
	}

	client, err := nvda.NewClient(*host, *port, *channel, "master", logger)
	if err != nil {
		fmt.Fprintln(os.Stderr, "подключение:", err)
		os.Exit(1)
	}
	defer client.Close()

	fmt.Printf("Подключено к %s:%s, канал %s\n", *host, *port, *channel)

	// Речь клиента складываем в канал, чтобы можно было измерять пинг
	// и одновременно печатать, что происходит на той стороне.
	speech := make(chan string, 256)
	joined := make(chan int, 4)

	go func() {
		for ev := range client.Events() {
			switch e := ev.(type) {
			case nvda.SpeakPacket:
				text := speechText(e.Sequence)
				if text != "" {
					select {
					case speech <- text:
					default:
					}
				}
			case nvda.ChannelJoinedPacket:
				for _, c := range e.Clients {
					if c.ConnectionType != "master" {
						select {
						case joined <- c.ID:
						default:
						}
					}
				}
			case nvda.ClientJoinedPacket:
				if e.ConnectionType != "master" {
					select {
					case joined <- e.ID:
					default:
					}
				}
			}
		}
	}()

	// печать речи клиента в фоне
	go func() {
		for text := range speech {
			if *verbose {
				fmt.Printf("  слышу: %s\n", text)
			}
		}
	}()

	fmt.Println("Ждём клиента…  (на управляемой машине должен быть включён NVDA Remote и разрешено управление)")
	var id int
	select {
	case id = <-joined:
		fmt.Printf("Клиент в канале: id %d\n", id)
	case <-time.After(*timeout):
		fmt.Fprintln(os.Stderr, "клиент не подключился за отведённое время")
		os.Exit(1)
	}

	if !*noPing {
		rtt, text, err := ping(client, speech, 6*time.Second)
		switch {
		case err != nil:
			fmt.Printf("Пинг: клиент не ответил за 6 с (%v). Проверь, что на той стороне разрешено управление.\n", err)
		default:
			fmt.Printf("Пинг клиента: %d мс, ответ: %q\n", rtt.Milliseconds(), truncate(text, 80))
		}
	}

	if !*skipStart {
		if !waitEnter("Нажмите Enter, чтобы запустить часть 1…") {
			fmt.Fprintln(os.Stderr, "нет ввода с клавиатуры — останавливаюсь, чтобы не нажимать вслепую. Есть флаг -start.")
			os.Exit(1)
		}
	}

	fmt.Printf("— часть 1 (%d команд) —\n", len(part1))
	if *dry {
		for _, l := range part1 {
			fmt.Printf("  %d: %s %s\n", l.num, l.kind, l.arg)
		}
	} else if err := run(part1, client, *delay, speech, *verbose); err != nil {
		fmt.Fprintln(os.Stderr, "ошибка:", err)
		os.Exit(1)
	}

	if !waitEnter("Пауза. Нажмите Enter для продолжения…") {
		fmt.Fprintln(os.Stderr, "нет ввода с клавиатуры — часть 2 не запускаю.")
		os.Exit(1)
	}

	fmt.Printf("— часть 2 (%d команд) —\n", len(part2))
	if *dry {
		for _, l := range part2 {
			fmt.Printf("  %d: %s %s\n", l.num, l.kind, l.arg)
		}
	} else if err := run(part2, client, *delay, speech, *verbose); err != nil {
		fmt.Fprintln(os.Stderr, "ошибка:", err)
		os.Exit(1)
	}

	fmt.Println("Скрипт выполнен.")
}

// ping отправляет безопасное нажатие (NVDA читает заголовок окна) и меряет,
// за сколько пришла речь от клиента.
func ping(c *nvda.NVDARemoteClient, speech <-chan string, timeout time.Duration) (time.Duration, string, error) {
	for len(speech) > 0 { // выбросить старое
		<-speech
	}
	start := time.Now()
	c.SendKeystroke("insert+t")
	select {
	case text := <-speech:
		return time.Since(start), text, nil
	case <-time.After(timeout):
		return 0, "", fmt.Errorf("нет речи")
	}
}

func run(lines []line, c *nvda.NVDARemoteClient, delay time.Duration, speech <-chan string, verbose bool) error {
	for _, l := range lines {
		switch l.kind {
		case "pause":
			continue
		case "wait":
			d, err := time.ParseDuration(l.arg + "ms")
			if err != nil {
				return fmt.Errorf("строка %d: %q: %w", l.num, l.raw, err)
			}
			if verbose {
				fmt.Printf("  · ждём %s\n", d)
			}
			time.Sleep(d)
			continue
		case "type":
			if verbose {
				fmt.Printf("  · печатаю %q\n", l.arg)
			}
			c.TypeString(l.arg, int(delay.Milliseconds()))
		case "say":
			c.SendSpeech(l.arg)
		case "key":
			if verbose {
				fmt.Printf("  · клавиша %s\n", l.arg)
			}
			c.SendKeystroke(l.arg)
		}
		time.Sleep(delay)
	}
	return nil
}

func loadScript(path string) (part1, part2 []line, err error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	num := 0
	second := false
	for sc.Scan() {
		num++
		raw := strings.TrimSpace(sc.Text())
		if raw == "" || strings.HasPrefix(raw, "#") || strings.HasPrefix(raw, "//") {
			continue
		}
		l := parseLine(num, raw)
		if l.kind == "pause" {
			if !second {
				second = true
			}
			continue
		}
		if second {
			part2 = append(part2, l)
		} else {
			part1 = append(part1, l)
		}
	}
	return part1, part2, sc.Err()
}

func parseLine(num int, raw string) line {
	fields := strings.SplitN(raw, " ", 2)
	cmd := strings.ToLower(strings.TrimSpace(fields[0]))
	arg := ""
	if len(fields) > 1 {
		arg = strings.TrimSpace(fields[1])
	}
	switch cmd {
	case "pause", "пауза":
		return line{num: num, kind: "pause", raw: raw}
	case "wait", "sleep", "ждать", "пауза-мс":
		return line{num: num, kind: "wait", arg: arg, raw: raw}
	case "type", "напечатать", "текст":
		return line{num: num, kind: "type", arg: arg, raw: raw}
	case "say", "speak", "сказать":
		return line{num: num, kind: "say", arg: arg, raw: raw}
	case "key", "keystroke", "клавиша", "нажать":
		return line{num: num, kind: "key", arg: arg, raw: raw}
	}
	// строка без команды — просто комбинация клавиш
	return line{num: num, kind: "key", arg: raw, raw: raw}
}

// waitEnter ждёт Enter. Возвращает false, если stdin кончился (запуск из скрипта
// без терминала) — тогда продолжать нельзя, иначе команды улетят вслепую.
func waitEnter(prompt string) bool {
	fmt.Println(prompt)
	r := bufio.NewReader(os.Stdin)
	line, err := r.ReadString('\n')
	if err != nil && line == "" {
		return false
	}
	return true
}

func speechText(seq []interface{}) string {
	var b strings.Builder
	for _, item := range seq {
		if s, ok := item.(string); ok {
			b.WriteString(s)
		}
	}
	return strings.TrimSpace(b.String())
}

func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}
