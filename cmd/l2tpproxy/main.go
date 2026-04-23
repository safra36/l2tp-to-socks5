package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/l2tpproxy/l2tpproxy/internal/config"
	"github.com/l2tpproxy/l2tpproxy/internal/manager"
)

var (
	version   = "dev"
	buildTime = "unknown"
)

func main() {
	configPath := flag.String("config", "l2tpproxy.conf", "path to config file")
	configTest := flag.Bool("configtest", false, "validate config and exit")
	debug := flag.Bool("debug", false, "enable debug logging")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Printf("l2tpproxy %s (built %s)\n", version, buildTime)
		os.Exit(0)
	}

	log.SetFlags(log.Ldate | log.Ltime | log.Lmicroseconds)

	cfg, err := config.Load(*configPath)
	if err != nil {
		log.Fatalf("failed to load config: %v", err)
	}

	if *configTest {
		fmt.Println("config OK")
		os.Exit(0)
	}

	if *debug {
		log.Println("debug mode enabled")
	}

	mgr, err := manager.New(cfg, *debug)
	if err != nil {
		log.Fatalf("failed to create manager: %v", err)
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	errCh := make(chan error, 1)
	go func() {
		errCh <- mgr.Run()
	}()

	select {
	case sig := <-sigCh:
		log.Printf("received signal %v, shutting down", sig)
		mgr.Shutdown()
	case err := <-errCh:
		if err != nil {
			log.Fatalf("manager exited with error: %v", err)
		}
	}
}
