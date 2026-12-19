// Command hvpn-demo exercises the Go core without any system or VPN access.
package main

import (
	"context"
	"fmt"
	"os"
	"time"

	"hvpn/internal/demo"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := demo.New()
	if err != nil {
		return err
	}
	defer c.Close()
	fmt.Println("Hvpn Core · локальная демонстрация без выхода в сеть")
	if failed := c.Start(ctx, nil); len(failed) > 0 {
		return fmt.Errorf("ошибки подключения %v", failed)
	}
	for _, id := range []string{"office", "home", "personal"} {
		address := "app." + id + ".test:443"
		conn, err := c.DialContext(ctx, "tcp", address)
		if err != nil {
			return err
		}
		defer conn.Close()
		reply, err := demo.Echo(conn)
		if err != nil {
			return err
		}
		if reply != id+" "+address+" ping" {
			return fmt.Errorf("неверный маршрут %s", id)
		}
		s, err := c.Status(id)
		if err != nil {
			return err
		}
		fmt.Printf("%-10s %-13s → %s   ↑ %d Б   ↓ %d Б\n", id, s.Protocol, address, s.Sent, s.Received)
		if id == "personal" {
			if err := c.Disconnect("office"); err != nil {
				return err
			}
			if _, err := demo.Echo(conn); err != nil {
				return err
			}
			fmt.Println("office отключён. Открытое соединение personal продолжает передавать данные.")
		}
	}
	return nil
}
