// Command hvpn-import is offline. It only reads the selected source.
package main

import (
	"flag"
	"fmt"
	"os"

	"hvpn/catalog"
)

func main() {
	from := flag.String("from", "", "Каталог Hvpn, store.json, .ovpn или JSON Xray")
	flag.Parse()
	if flag.NArg() != 0 {
		flag.Usage()
		os.Exit(2)
	}
	var c *catalog.Catalog
	var err error
	if *from == "" {
		c, err = catalog.Existing()
	} else {
		c, err = catalog.Import(*from)
	}
	if err != nil {
		fail(err)
	}
	s := c.Summary()
	fmt.Printf("Профили VPN %d, конфигурации OpenVPN %d, узлы Xray %d\n", s.Profiles, s.OpenVPN, s.Xray)
	fmt.Printf("В архиве %d, отключено %d, пропущено %d, последние подключения %d\n", s.Archive, s.Disabled, s.Skipped, s.Restorable)
	fmt.Printf("Правила %d, ссылки на геонаборы %d\n", s.Rules, s.Geo)
	instance, err := c.NewCore(catalog.Runtime{})
	if err != nil {
		fail(err)
	}
	_ = instance.Close()
	if s.Geo > 0 {
		fmt.Println("Локальные правила GeoIP/GeoSite проверены.")
	}
	fmt.Println("Проверка завершена без записи и подключения.")
}
func fail(err error) { fmt.Fprintln(os.Stderr, err); os.Exit(1) }
