// fakeslave — тестовая «управляемая машина»: подключается к NVDA Remote
// как slave и печатает всё, что ему присылают. Нужен, чтобы проверять
// nvscript и lngui без настоящего NVDA.
package main

import (
	"flag"
	"fmt"
	"log/slog"
	"os"

	nvda "github.com/denizsincar29/nvda_remote_go"
)

func main() {
	host := flag.String("host", "127.0.0.1", "сервер")
	port := flag.String("port", "6380", "порт")
	channel := flag.String("channel", "9997", "ключ")
	flag.Parse()

	c, err := nvda.NewClient(*host, *port, *channel, "slave", slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn})))
	if err != nil {
		fmt.Fprintln(os.Stderr, "подключение:", err)
		os.Exit(1)
	}
	fmt.Printf("Подключён как slave к %s:%s, канал %s\n", *host, *port, *channel)

	for p := range c.Events() {
		switch e := p.(type) {
		case nvda.KeyPacket:
			fmt.Printf("key vk=%d pressed=%v\n", e.VKCode, e.Pressed)
		case nvda.ChannelJoinedPacket:
			fmt.Printf("в канале %q, я id %d\n", e.Channel, e.ID)
		case nvda.SpeakPacket:
			fmt.Printf("(речь) %v\n", e.Sequence)
		}
	}
}
