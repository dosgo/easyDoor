package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"

	"easyvpn/app"
)

func main() {
	configPath := flag.String("config", "easyvpn.json", "configuration file path")
	webPort := flag.Int("web-port", 8080, "loopback management port (0 = auto)")
	flag.Usage = func() {
		fmt.Fprintln(flag.CommandLine.Output(), "Usage: easyDoor [options]")
		flag.PrintDefaults()
	}
	flag.Parse()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := app.Run(ctx, *configPath, *webPort); err != nil {
		log.Fatal(err)
	}
}
