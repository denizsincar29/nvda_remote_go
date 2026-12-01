package main

import (
	"bufio"
	"fmt"
	"math/rand"
	"os"
	"strconv"
	"strings"
	"time"
)

type line struct {
	num  int
	kind string
	arg  []string
	raw  string
}

type script struct {
	part1, part2 []line
}

func loadScript(path string) (*script, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	sc := &script{}
	s := bufio.NewScanner(f)
	s.Buffer(make([]byte, 0, 64*1024), 4<<20)
	num, second := 0, false
	for s.Scan() {
		num++
		raw := strings.TrimSpace(s.Text())
		if raw == "" || strings.HasPrefix(raw, "#") || strings.HasPrefix(raw, "//") {
			continue
		}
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
			sc.part2 = append(sc.part2, l)
		} else {
			sc.part1 = append(sc.part1, l)
		}
	}
	return sc, s.Err()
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
	case "jumpkey":
		return line{num: num, kind: "jumpkey", arg: args, raw: raw}
	case "hold", "удержание":
		return line{num: num, kind: "hold", arg: args, raw: raw}
	case "jitter":
		return line{num: num, kind: "jitter", arg: args, raw: raw}
	case "jumpstart":
		return line{num: num, kind: "jumpstart", arg: args, raw: raw}
	case "jumptap":
		return line{num: num, kind: "jumptap", arg: args, raw: raw}
	case "jumppause":
		return line{num: num, kind: "jumppause", arg: args, raw: raw}
	}
	return line{num: num, kind: "key", arg: []string{strings.Join(fields, "")}, raw: raw}
}

// ---------------------------------------------------------------- runner ----

type sender interface {
	SendKeystroke(k string)
	SendKey(k string, pressed bool)
	TypeString(s string, delay int)
	SendSpeech(s string, priority ...int)
}

type runner struct {
	c       sender
	verbose bool

	jumpKey              string
	holdMin, holdMax     time.Duration
	jitterMin, jitterMax time.Duration
	startMin, startMax   time.Duration
	tapMin, tapMax       time.Duration
	pauseMin, pauseMax   time.Duration

	// cancelled проверяется между командами: если true — выходим.
	cancelled func() bool
	onStep    func(string)
}

func newRunner(c sender) *runner {
	return &runner{
		c:       c,
		jumpKey: "d",
		holdMin: 50 * time.Millisecond, holdMax: 50 * time.Millisecond,
		jitterMin: 100 * time.Millisecond, jitterMax: 200 * time.Millisecond,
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

func (r *runner) sleep(d time.Duration) bool {
	const slice = 25 * time.Millisecond
	for d > 0 {
		if r.cancelled != nil && r.cancelled() {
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

func (r *runner) applySetting(l line) error {
	switch l.kind {
	case "jumpkey":
		if len(l.arg) > 0 {
			r.jumpKey = strings.Join(l.arg, "+")
		}
	case "hold":
		a, b, err := parseRange(l.arg)
		if err != nil {
			return err
		}
		r.holdMin, r.holdMax = a, b
	case "jitter":
		a, b, err := parseRange(l.arg)
		if err != nil {
			return err
		}
		r.jitterMin, r.jitterMax = a, b
	case "jumpstart":
		a, b, err := parseRange(l.arg)
		if err != nil {
			return err
		}
		r.startMin, r.startMax = a, b
	case "jumptap":
		a, b, err := parseRange(l.arg)
		if err != nil {
			return err
		}
		r.tapMin, r.tapMax = a, b
	case "jumppause":
		a, b, err := parseRange(l.arg)
		if err != nil {
			return err
		}
		r.pauseMin, r.pauseMax = a, b
	}
	return nil
}

func (r *runner) pressHold(k string, hold time.Duration) {
	if strings.Contains(k, "+") {
		r.c.SendKeystroke(k)
		return
	}
	r.c.SendKey(k, true)
	time.Sleep(hold)
	r.c.SendKey(k, false)
}

var tapKeys = map[rune]string{'f': "upArrow", 'b': "downArrow", 'l': "leftArrow", 'r': "rightArrow"}

type tap struct {
	key   string
	count int
}

func parseJumpSpec(args []string) ([]tap, error) {
	joined := strings.ToLower(strings.Join(args, ""))
	joined = strings.NewReplacer(
		"вперёд", "f", "вперед", "f", "назад", "b", "влево", "l", "вправо", "r",
		"forward", "f", "back", "b", "left", "l", "right", "r",
	).Replace(joined)

	var taps []tap
	count, haveCount := 0, false
	for _, ch := range joined {
		switch {
		case ch >= '0' && ch <= '9':
			count = count*10 + int(ch-'0')
			haveCount = true
		case tapKeys[ch] != "":
			n := 1
			if haveCount {
				n = count
			}
			taps = append(taps, tap{key: tapKeys[ch], count: n})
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
	r.pressHold(r.jumpKey, r.d(r.holdMin, r.holdMax))
	if !r.sleep(r.d(r.startMin, r.startMax)) {
		return errCancelled
	}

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
			if r.cancelled != nil && r.cancelled() {
				return errCancelled
			}
			r.pressHold(t.key, r.d(r.holdMin, r.holdMax))
			if !r.sleep(r.d(gap/2, gap)) {
				return errCancelled
			}
		}
	}
	if !r.sleep(r.d(r.pauseMin, r.pauseMax)) {
		return errCancelled
	}
	return nil
}

var errCancelled = fmt.Errorf("остановлено")

func (r *runner) run(lines []line) error {
	for _, l := range lines {
		if r.cancelled != nil && r.cancelled() {
			return errCancelled
		}
		if err := r.applySetting(l); err != nil {
			return fmt.Errorf("строка %d: %w", l.num, err)
		}
		if r.onStep != nil {
			r.onStep(l.raw)
		}
		switch l.kind {
		case "wait":
			a, b, err := parseRange(l.arg)
			if err != nil {
				return err
			}
			if !r.sleep(r.d(a, b)) {
				return errCancelled
			}
		case "key":
			if len(l.arg) == 0 || l.arg[0] == "" {
				continue
			}
			r.pressHold(l.arg[0], r.d(r.holdMin, r.holdMax))
			if !r.sleep(r.d(r.jitterMin, r.jitterMax)) {
				return errCancelled
			}
		case "type":
			r.c.TypeString(l.arg[0], 60)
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
				if !r.sleep(r.d(400*time.Millisecond, 700*time.Millisecond)) {
					return errCancelled
				}
			}
		case "jump":
			if err := r.jump(l.arg); err != nil {
				return err
			}
		}
	}
	return nil
}

// parseRange: "500", "100-200", "0.1-0.2" (дробное — секунды).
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
