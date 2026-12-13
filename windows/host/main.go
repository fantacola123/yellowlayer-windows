package main

import (
	"context"
	_ "embed"
	"flag"
	"fmt"
	"log"
	"net/netip"
	"os"
	"os/signal"
)

//go:embed LICENSES.txt
var licenses string

func serve() error {
	showLicenses := flag.Bool("licenses", false, "показать лицензии и выйти")
	med := flag.String("mediator", defaultMediator, "IPv4:порт посредника")
	listen := flag.String("listen", "0.0.0.0:35555", "локальный IPv4:порт UDP")
	flag.Parse()
	if *showLicenses {
		fmt.Print(licenses)
		return nil
	}
	mediator, err := netip.ParseAddrPort(*med)
	if err != nil || !mediator.Addr().Is4() || mediator.Port() == 0 || mediator.Addr().IsUnspecified() || mediator.Addr().IsMulticast() {
		return fmt.Errorf("неверный адрес посредника")
	}
	local, err := netip.ParseAddrPort(*listen)
	if err != nil || !local.Addr().Is4() || local.Port() == 0 || flag.NArg() != 0 {
		return fmt.Errorf("ожидается -listen IPv4:порт и -mediator IPv4:порт")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	srv, err := start(local, mediator)
	if err != nil {
		return err
	}
	defer srv.engine.Close()
	if err = srv.register(); err != nil {
		return err
	}
	fmt.Printf("YellowLayer Host 1.0 | UDP %s | посредник %s\n", local, mediator)
	fmt.Println("Ключ даёт доступ к сети хоста. Передавайте только доверенным пользователям.")
	fmt.Printf("\n%s\n\n", srv.id.invite)
	fmt.Println("Ожидание клиентов. Остановка: Ctrl+C. При перезапуске ключ изменится.")
	return srv.run(ctx)
}

func main() {
	log.SetFlags(log.Ltime)
	if err := serve(); err != nil {
		log.Print(err)
		os.Exit(1)
	}
}
