// Команда nvscript: подключается к NVDA Remote как master, ждёт клиента,
// проверяет пинг и проигрывает скрипт нажатий из текстового файла.
//
// Формат скрипта (построчно, регистр не важен):
//
//	pause                        — остановиться и ждать Enter
//	wait 500                     — пауза 500 мс (можно "wait 1000-2000")
//	key ctrl+shift+t             — нажать комбинацию
//	type привет                  — напечатать строку по символам
//	say текст                    — отправить текст в речь клиента
//	enter                        — строка без команды = нажатие клавиши
//
//	настройки:
//	jumpkey ctrl+space           — клавиша прыжка (у человека d, у меня ctrl+space)
//	jitter 100-200               — случайная задержка между нажатиями
//	jumptap 40-90                — задержка между стрелками внутри прыжка
//	jumppause 1000-2000          — пауза после прыжка
//
//	действия:
//	jump 3f 2l                   — прыжок: 3 вперёд, 2 влево (f/b/l/r, "3f2l", "fffrll")
//	compass                      — нажать пробел (компас) и прочитать градусы
//	turn right 90 / turn left 45 — поворот shift+стрелка, 45° за нажатие
//	face north / face 135        — встать на направление (n/ne/e/se/s/sw/w/nw и по-русски)
//
// Всё до первого pause — часть 1, всё после — часть 2.
package main

import (
	"bufio"
	"flag"
	"fmt"
	"log/slog"
	"math/rand"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	nvda "github.com/denizsincar29/nvda_remote_go"
)

func main() {
	host := flag.String("host", "nvdaremote.com", "сервер NVDA Remote")
	port := flag.String("port", "6837", "порт сервера")
	channel := flag.String("channel", "", "канал (обязательно)")
	scriptPath := flag.String("script", "", "файл скрипта (обязательно)")
	timeout := flag.Duration("timeout", 10*time.Minute, "сколько ждать подключения клиента")
	noPing := flag.Bool("no-ping", false, "не проверять пинг клиента")
	dry := flag.Bool("dry-run", false, "только показать команды, ничего не нажимать")
	skipStart := flag.Bool("start", false, "не ждать Enter перед частью 1")
	verbose := flag.Bool("v", false, "подробный лог")
	offline := flag.Bool("offline", false, "только разобрать скрипт и выйти, без подключения")
	jumpKeyFlag := flag.String("jumpkey", "", "переопределить клавишу прыжка (например d)")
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

	if *offline {
		tmp := newRunner(nil, nil, *verbose)
		if err := tmp.loadSettings(part1); err != nil {
			fmt.Fprintln(os.Stderr, "настройки:", err)
			os.Exit(1)
		}
		fmt.Printf("Прыжок: %s, удержание %d–%d мс, старт %d–%d мс, стрелки %d–%d мс, после прыжка %d–%d мс\n",
			tmp.jumpKey, tmp.holdMin.Milliseconds(), tmp.holdMax.Milliseconds(),
			tmp.startMin.Milliseconds(), tmp.startMax.Milliseconds(),
			tmp.tapMin.Milliseconds(), tmp.tapMax.Milliseconds(),
			tmp.pauseMin.Milliseconds(), tmp.pauseMax.Milliseconds())
		fmt.Printf("— часть 1 (%d команд) —\n", len(part1))
		printDry(part1)
		if len(part2) > 0 {
			fmt.Printf("— часть 2 (%d команд) —\n", len(part2))
			printDry(part2)
		}
		return
	}

	client, err := nvda.NewClient(*host, *port, *channel, "master", logger)
	if err != nil {
		fmt.Fprintln(os.Stderr, "подключение:", err)
		os.Exit(1)
	}
	defer client.Close()

	fmt.Printf("Подключено к %s:%s, канал %s\n", *host, *port, *channel)

	speech := make(chan string, 512)
	joined := make(chan int, 4)

	go func() {
		for ev := range client.Events() {
			switch e := ev.(type) {
			case nvda.SpeakPacket:
				if text := speechText(e.Sequence); text != "" {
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

	fmt.Println("Ждём клиента…  (на управляемой машине должен быть включён NVDA Remote и разрешено управление)")
	var id int
	select {
	case id = <-joined:
		fmt.Printf("Клиент в канале: id %d\n", id)
	case <-time.After(*timeout):
		fmt.Fprintln(os.Stderr, "клиент не подключился за отведённое время")
		os.Exit(1)
	}

	if !*noPing && !*dry {
		rtt, text, err := ping(client, speech, 6*time.Second)
		if err != nil {
			fmt.Printf("Пинг: клиент не ответил за 6 с (%v). Проверь, что на той стороне разрешено управление.\n", err)
		} else {
			fmt.Printf("Пинг клиента: %d мс, ответ: %q\n", rtt.Milliseconds(), truncate(text, 80))
		}
	}

	r := newRunner(client, speech, *verbose)
	if err := r.loadSettings(part1); err != nil {
		fmt.Fprintln(os.Stderr, "настройки:", err)
		os.Exit(1)
	}
	if *jumpKeyFlag != "" {
		r.jumpKey = *jumpKeyFlag
	}
	fmt.Printf("Прыжок: %s | удержание %d–%d мс | старт стрелок %d–%d мс | стрелки %d–%d мс | пауза %d–%d мс\n",
		r.jumpKey, r.holdMin.Milliseconds(), r.holdMax.Milliseconds(),
		r.startMin.Milliseconds(), r.startMax.Milliseconds(),
		r.tapMin.Milliseconds(), r.tapMax.Milliseconds(),
		r.pauseMin.Milliseconds(), r.pauseMax.Milliseconds())

	if !*skipStart && !*dry {
		if !waitEnter("Нажмите Enter, чтобы запустить часть 1…") {
			fmt.Fprintln(os.Stderr, "нет ввода с клавиатуры — останавливаюсь, чтобы не нажимать вслепую. Есть флаг -start.")
			os.Exit(1)
		}
	}

	fmt.Printf("— часть 1 (%d команд) —\n", len(part1))
	if *dry {
		printDry(part1)
	} else if err := r.run(part1); err != nil {
		fmt.Fprintln(os.Stderr, "ошибка:", err)
		os.Exit(1)
	}

	if len(part2) > 0 && !*dry && !waitEnter("Пауза. Нажмите Enter для продолжения…") {
		fmt.Fprintln(os.Stderr, "нет ввода с клавиатуры — часть 2 не запускаю.")
		os.Exit(1)
	}

	fmt.Printf("— часть 2 (%d команд) —\n", len(part2))
	if *dry {
		printDry(part2)
	} else if err := r.run(part2); err != nil {
		fmt.Fprintln(os.Stderr, "ошибка:", err)
		os.Exit(1)
	}

	fmt.Println("Скрипт выполнен.")
}

// ---------------------------------------------------------------- скрипт ----

type line struct {
	num  int
	kind string
	arg  []string
	raw  string
}

func loadScript(path string) (part1, part2 []line, err error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	num, second := 0, false
	for sc.Scan() {
		num++
		raw := strings.TrimSpace(sc.Text())
		if raw == "" || strings.HasPrefix(raw, "#") || strings.HasPrefix(raw, "//") {
			continue
		}
		// отрезаем комментарий в конце строки, но не в type/say (там # может быть текстом)
		head := strings.ToLower(strings.Fields(raw)[0])
		if head != "type" && head != "say" && head != "напечатать" && head != "сказать" && head != "текст" {
			if i := strings.Index(raw, " #"); i > 0 {
				raw = strings.TrimSpace(raw[:i])
			}
		}
		if raw == "" {
			continue
		}
		l := parseLine(num, raw)
		if l.kind == "pause" {
			second = true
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
	fields := strings.Fields(raw)
	cmd := strings.ToLower(fields[0])
	args := fields[1:]
	rest := strings.TrimSpace(strings.TrimPrefix(raw, fields[0]))
	switch cmd {
	case "pause", "пауза":
		return line{num: num, kind: "pause", raw: raw}
	case "wait", "sleep", "ждать":
		return line{num: num, kind: "wait", arg: args, raw: raw}
	case "type", "напечатать", "текст":
		return line{num: num, kind: "type", arg: []string{rest}, raw: raw}
	case "say", "speak", "сказать":
		return line{num: num, kind: "say", arg: []string{rest}, raw: raw}
	case "key", "keystroke", "клавиша", "нажать":
		return line{num: num, kind: "key", arg: []string{strings.Join(args, "")}, raw: raw}
	case "step", "шаг", "шаги":
		return line{num: num, kind: "step", arg: args, raw: raw}
	case "jump", "прыжок":
		return line{num: num, kind: "jump", arg: args, raw: raw}
	case "turn", "поворот":
		return line{num: num, kind: "turn", arg: args, raw: raw}
	case "face", "встать":
		return line{num: num, kind: "face", arg: args, raw: raw}
	case "compass", "компас":
		return line{num: num, kind: "compass", raw: raw}
	case "jumpkey", "прыжок-клавиша":
		return line{num: num, kind: "jumpkey", arg: args, raw: raw}
	case "jitter", "джиттер":
		return line{num: num, kind: "jitter", arg: args, raw: raw}
	case "jumpstart":
		return line{num: num, kind: "jumpstart", arg: args, raw: raw}
	case "hold", "удержание":
		return line{num: num, kind: "hold", arg: args, raw: raw}
	case "jumptap":
		return line{num: num, kind: "jumptap", arg: args, raw: raw}
	case "jumppause":
		return line{num: num, kind: "jumppause", arg: args, raw: raw}
	}
	return line{num: num, kind: "key", arg: []string{strings.Join(fields, "")}, raw: raw}
}

func printDry(lines []line) {
	for _, l := range lines {
		extra := ""
		switch l.kind {
		case "jump":
			if taps, err := parseJumpSpec(l.arg); err == nil {
				extra = "  → " + describeTaps(taps)
			} else {
				extra = "  → ОШИБКА: " + err.Error()
			}
		case "wait", "jitter", "jumptap", "jumppause", "jumpstart":
			if a, b, err := parseRange(l.arg); err == nil {
				extra = fmt.Sprintf("  → %d–%d мс", a.Milliseconds(), b.Milliseconds())
			} else {
				extra = "  → ОШИБКА: " + err.Error()
			}
		case "face":
			if len(l.arg) > 0 {
				if d, ok := parseDirection(strings.ToLower(l.arg[0])); ok {
					extra = fmt.Sprintf("  → %d°", d)
				}
			}
		}
		fmt.Printf("  %3d: %-9s %s%s\n", l.num, l.kind, strings.Join(l.arg, " "), extra)
	}
}

// ---------------------------------------------------------------- runner ----

type runner struct {
	c       *nvda.NVDARemoteClient
	speech  <-chan string
	verbose bool

	jumpKey              string
	jitterMin, jitterMax time.Duration
	holdMin, holdMax     time.Duration
	startMin, startMax   time.Duration
	tapMin, tapMax       time.Duration
	pauseMin, pauseMax   time.Duration

	heading *int
}

func newRunner(c *nvda.NVDARemoteClient, speech <-chan string, verbose bool) *runner {
	return &runner{
		c: c, speech: speech, verbose: verbose,
		jumpKey:   "ctrl+space",
		jitterMin: 100 * time.Millisecond, jitterMax: 200 * time.Millisecond,
		holdMin: 50 * time.Millisecond, holdMax: 50 * time.Millisecond,
		startMin: 100 * time.Millisecond, startMax: 200 * time.Millisecond,
		tapMin: 25 * time.Millisecond, tapMax: 60 * time.Millisecond,
		pauseMin: 1000 * time.Millisecond, pauseMax: 2000 * time.Millisecond,
	}
}

func (r *runner) d(min, max time.Duration) time.Duration {
	if max <= min {
		return min
	}
	return min + time.Duration(rand.Int63n(int64(max-min)+1))
}

func (r *runner) sleepJitter() { time.Sleep(r.d(r.jitterMin, r.jitterMax)) }

func (r *runner) loadSettings(lines []line) error {
	for _, l := range lines {
		if err := r.applySetting(l); err != nil {
			return err
		}
	}
	return nil
}

func (r *runner) applySetting(l line) error {
	switch l.kind {
	case "jumpkey":
		if len(l.arg) > 0 {
			r.jumpKey = strings.Join(l.arg, "+")
		}
	case "jitter":
		a, b, err := parseRange(l.arg)
		if err != nil {
			return l.err(err)
		}
		r.jitterMin, r.jitterMax = a, b
	case "hold":
		a, b, err := parseRange(l.arg)
		if err != nil {
			return l.err(err)
		}
		r.holdMin, r.holdMax = a, b
	case "jumpstart":
		a, b, err := parseRange(l.arg)
		if err != nil {
			return l.err(err)
		}
		r.startMin, r.startMax = a, b
	case "jumptap":
		a, b, err := parseRange(l.arg)
		if err != nil {
			return l.err(err)
		}
		r.tapMin, r.tapMax = a, b
	case "jumppause":
		a, b, err := parseRange(l.arg)
		if err != nil {
			return l.err(err)
		}
		r.pauseMin, r.pauseMax = a, b
	}
	return nil
}

func (l line) err(err error) error {
	return fmt.Errorf("строка %d (%q): %w", l.num, l.raw, err)
}

func (r *runner) run(lines []line) error {
	for _, l := range lines {
		if err := r.applySetting(l); err != nil {
			return err
		}
		switch l.kind {
		case "wait":
			a, b, err := parseRange(l.arg)
			if err != nil {
				return l.err(err)
			}
			time.Sleep(r.d(a, b))
		case "key":
			if len(l.arg) == 0 || l.arg[0] == "" {
				continue
			}
			r.pressHold(l.arg[0], r.d(r.holdMin, r.holdMax))
			r.sleepJitter()
		case "type":
			r.c.TypeString(l.arg[0], 60)
			r.sleepJitter()
		case "say":
			r.c.SendSpeech(l.arg[0])
		case "step":
			n := 1
			if len(l.arg) > 0 {
				if v, err := strconv.Atoi(l.arg[0]); err == nil && v > 0 {
					n = v
				}
			}
			for i := 0; i < n; i++ {
				r.pressHold("upArrow", r.d(r.holdMin, r.holdMax))
				time.Sleep(r.d(400*time.Millisecond, 700*time.Millisecond))
			}
			r.sleepJitter()
		case "jump":
			if err := r.jump(l.arg); err != nil {
				return l.err(err)
			}
		case "turn":
			if err := r.turn(l.arg); err != nil {
				return l.err(err)
			}
		case "face":
			if err := r.face(l.arg); err != nil {
				return l.err(err)
			}
		case "compass":
			deg, text, err := r.readCompass(3 * time.Second)
			if err != nil {
				fmt.Printf("  компас: %v (%q)\n", err, truncate(text, 80))
			} else {
				fmt.Printf("  компас: %d°\n", deg)
			}
		}
	}
	return nil
}

// pressHold нажимает клавишу и держит её hold миллисекунд (библиотека жёстко
// держит 50 мс — для игры это может быть слишком коротко).
func (r *runner) pressHold(k string, hold time.Duration) {
	if r.verbose {
		fmt.Printf("  · %s (держу %d мс)\n", k, hold.Milliseconds())
	}
	if strings.Contains(k, "+") {
		r.c.SendKeystroke(k)
		return
	}
	r.c.SendKey(k, true)
	time.Sleep(hold)
	r.c.SendKey(k, false)
}

func (r *runner) press(k string) {
	if r.verbose {
		fmt.Printf("  · %s\n", k)
	}
	r.c.SendKeystroke(k)
}

// ---------------------------------------------------------------- прыжок ----

type tap struct {
	key   string
	count int
}

// parseJumpSpec понимает "2l 1f", "3f2l", "ffll", "2 влево 1 вперёд".
// Порядок нажатий сохраняется как в тексте скрипта.
func parseJumpSpec(args []string) ([]tap, error) {
	joined := strings.ToLower(strings.Join(args, ""))
	joined = strings.NewReplacer(
		"вперёд", "f", "вперед", "f", "назад", "b", "влево", "l", "вправо", "r",
		"forward", "f", "back", "b", "left", "l", "right", "r", "up", "f", "down", "b",
	).Replace(joined)

	keys := map[rune]string{'f': "upArrow", 'b': "downArrow", 'l': "leftArrow", 'r': "rightArrow"}
	var taps []tap
	count, haveCount := 0, false
	for _, ch := range joined {
		switch {
		case ch >= '0' && ch <= '9':
			count = count*10 + int(ch-'0')
			haveCount = true
		case keys[ch] != "":
			n := 1
			if haveCount {
				n = count
			}
			taps = append(taps, tap{key: keys[ch], count: n})
			count, haveCount = 0, false
		case ch == ',' || ch == '+' || ch == ' ':
		default:
			return nil, fmt.Errorf("не понимаю %q", string(ch))
		}
	}
	if len(taps) == 0 {
		return nil, fmt.Errorf("пустой прыжок")
	}
	return taps, nil
}

func (r *runner) jump(args []string) error {
	taps, err := parseJumpSpec(args)
	if err != nil {
		return err
	}
	start := time.Now()
	if r.verbose {
		fmt.Printf("  · прыжок: %s\n", describeTaps(taps))
	}

	r.pressHold(r.jumpKey, r.d(r.holdMin, r.holdMax))
	startDelay := r.d(r.startMin, r.startMax)
	time.Sleep(startDelay)

	total := 0
	for _, t := range taps {
		total += t.count
	}
	left := 700*time.Millisecond - time.Since(start) - 50*time.Millisecond
	if left <= 0 {
		left = 300 * time.Millisecond
	}
	gap := left / time.Duration(total+1)
	if gap < r.tapMin {
		gap = r.tapMin
	}
	if gap > r.tapMax {
		gap = r.tapMax
	}
	for _, t := range taps {
		for i := 0; i < t.count; i++ {
			r.pressHold(t.key, r.d(r.holdMin, r.holdMax))
			time.Sleep(r.d(gap/2, gap))
		}
	}
	if r.verbose {
		fmt.Printf("  · прыжок: нажал, +%d мс до первой стрелки, всего %d мс\n",
			startDelay.Milliseconds(), time.Since(start).Milliseconds())
	}

	time.Sleep(r.d(r.pauseMin, r.pauseMax))
	return nil
}

func describeTaps(taps []tap) string {
	names := map[string]string{"upArrow": "↑", "downArrow": "↓", "leftArrow": "←", "rightArrow": "→"}
	var b strings.Builder
	for _, t := range taps {
		fmt.Fprintf(&b, "%d%s ", t.count, names[t.key])
	}
	return strings.TrimSpace(b.String())
}

// ---------------------------------------------------------------- компас ----

var degRe = regexp.MustCompile(`(\d{1,3})\s*(?:°|deg|degrees|градус)`)

func parseDegrees(s string) (int, bool) {
	low := strings.ToLower(s)
	if m := degRe.FindStringSubmatch(low); m != nil {
		if n, err := strconv.Atoi(m[1]); err == nil && n >= 0 && n <= 360 {
			return n % 360, true
		}
	}
	for name, deg := range map[string]int{
		"north": 0, "север": 0,
		"northeast": 45, "north-east": 45, "северо-восток": 45,
		"east": 90, "восток": 90,
		"southeast": 135, "south-east": 135, "юго-восток": 135,
		"south": 180, "юг": 180,
		"southwest": 225, "south-west": 225, "юго-запад": 225,
		"west": 270, "запад": 270,
		"northwest": 315, "north-west": 315, "северо-запад": 315,
	} {
		if strings.Contains(low, name) {
			return deg, true
		}
	}
	return 0, false
}

func (r *runner) readCompass(timeout time.Duration) (int, string, error) {
	for len(r.speech) > 0 {
		<-r.speech
	}
	r.c.SendKeystroke("space")
	deadline := time.Now().Add(timeout)
	var last string
	for time.Now().Before(deadline) {
		select {
		case s := <-r.speech:
			last = s
			if r.verbose {
				fmt.Printf("  слышу: %s\n", s)
			}
			if deg, ok := parseDegrees(s); ok {
				r.heading = &deg
				return deg, s, nil
			}
		case <-time.After(80 * time.Millisecond):
		}
	}
	return 0, last, fmt.Errorf("компас не назвал градусы")
}

func norm(deg int) int {
	deg %= 360
	if deg < 0 {
		deg += 360
	}
	return deg
}

// roundDiv округляет к ближайшему целому (half away from zero).
func roundDiv(x float64) int {
	if x < 0 {
		return -int(-x + 0.5)
	}
	return int(x + 0.5)
}

func (r *runner) turn(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("нужно: turn right 90 или turn left 45")
	}
	dir, i := 1, 0
	switch strings.ToLower(args[0]) {
	case "left", "влево", "л", "-":
		dir, i = -1, 1
	case "right", "вправо", "п", "+":
		dir, i = 1, 1
	}
	if i >= len(args) {
		return fmt.Errorf("нужны градусы")
	}
	deg, err := strconv.Atoi(args[i])
	if err != nil {
		return fmt.Errorf("градусы: %w", err)
	}
	return r.turnBy(dir * deg)
}

func (r *runner) face(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("нужно направление или градусы")
	}
	a := strings.ToLower(args[0])
	if deg, ok := parseDirection(a); ok {
		return r.turnBy(absDelta(r.currentHeading(), deg))
	}
	deg, err := strconv.Atoi(a)
	if err != nil {
		return fmt.Errorf("не понимаю направление %q", a)
	}
	return r.faceDegrees(norm(deg))
}

func parseDirection(s string) (int, bool) {
	dirs := map[string]int{
		"n": 0, "north": 0, "с": 0, "север": 0,
		"ne": 45, "northeast": 45, "св": 45, "северо-восток": 45,
		"e": 90, "east": 90, "в": 90, "восток": 90,
		"se": 135, "southeast": 135, "юв": 135, "юго-восток": 135,
		"s": 180, "south": 180, "ю": 180, "юг": 180,
		"sw": 225, "southwest": 225, "юз": 225, "юго-запад": 225,
		"w": 270, "west": 270, "з": 270, "запад": 270,
		"nw": 315, "northwest": 315, "сз": 315, "северо-запад": 315,
	}
	d, ok := dirs[s]
	return d, ok
}

// currentHeading берёт известный курс, а если его нет — читает компас.
func (r *runner) currentHeading() int {
	if r.heading != nil {
		return *r.heading
	}
	deg, text, err := r.readCompass(3 * time.Second)
	if err != nil {
		fmt.Printf("  компас не ответил (%v), считаю курс нулевым\n", truncate(text, 40))
		return 0
	}
	return deg
}

func absDelta(from, to int) int {
	d := norm(to - from)
	if d > 180 {
		d -= 360
	}
	return d
}

func (r *runner) turnBy(delta int) error {
	cur := r.currentHeading()
	steps := roundDiv(float64(delta) / 45)
	if steps == 0 {
		if r.verbose {
			fmt.Printf("  · уже на месте\n")
		}
		return nil
	}
	key := "shift+rightArrow"
	if steps < 0 {
		key = "shift+leftArrow"
	}
	n := steps
	if n < 0 {
		n = -n
	}
	if r.verbose {
		fmt.Printf("  · поворот %d° = %d нажатий %s\n", steps*45, n, key)
	}
	for i := 0; i < n; i++ {
		r.press(key)
		r.sleepJitter()
	}
	h := norm(cur + steps*45)
	r.heading = &h
	fmt.Printf("  повернулся примерно на %d°\n", h)

	deg, _, err := r.readCompass(3 * time.Second)
	if err != nil {
		return nil
	}
	fmt.Printf("  компас: %d°\n", deg)
	if diff := absDelta(deg, norm(cur+delta)); diff != 0 && diff%45 == 0 {
		extra := diff / 45
		k := "shift+rightArrow"
		if extra < 0 {
			k = "shift+leftArrow"
			extra = -extra
		}
		fmt.Printf("  подправляю на %d нажатий\n", extra)
		for i := 0; i < extra; i++ {
			r.press(k)
			r.sleepJitter()
		}
		h := norm(deg + diff)
		r.heading = &h
	}
	return nil
}

func (r *runner) faceDegrees(target int) error {
	return r.turnBy(absDelta(r.currentHeading(), target))
}

// ---------------------------------------------------------------- утилиты ---

// parseRange понимает "500", "100-200", "0.1-0.2" (дробное — секунды), "1-2".
func parseRange(args []string) (time.Duration, time.Duration, error) {
	s := strings.Join(args, "")
	if s == "" {
		return 0, 0, fmt.Errorf("нужно число миллисекунд")
	}
	parts := strings.SplitN(s, "-", 2)
	parse := func(v string) (time.Duration, error) {
		v = strings.ReplaceAll(v, ",", ".")
		f, err := strconv.ParseFloat(v, 64)
		if err != nil {
			return 0, fmt.Errorf("не число: %q", v)
		}
		if strings.Contains(v, ".") {
			return time.Duration(f * float64(time.Second)), nil
		}
		return time.Duration(int(f)) * time.Millisecond, nil
	}
	a, err := parse(parts[0])
	if err != nil {
		return 0, 0, err
	}
	b := a
	if len(parts) == 2 {
		if b, err = parse(parts[1]); err != nil {
			return 0, 0, err
		}
	}
	if b < a {
		a, b = b, a
	}
	return a, b, nil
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

func waitEnter(prompt string) bool {
	fmt.Println(prompt)
	r := bufio.NewReader(os.Stdin)
	line, err := r.ReadString('\n')
	if err != nil && line == "" {
		return false
	}
	return true
}

func ping(c *nvda.NVDARemoteClient, speech <-chan string, timeout time.Duration) (time.Duration, string, error) {
	for len(speech) > 0 {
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
