// Command saring: filter DNS Trust Positif untuk ISP (dnsdist + unbound).
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
)

const usage = `Pemakaian: saring [-c /etc/saring/saring.yaml] <perintah>

Perintah:
  serve                  jalankan daemon (dashboard, block page, updater, log)
  update [--force]       unduh daftar Trust Positif sekarang
  update --accept        terima daftar yang tertahan karena turun drastis
  check <domain> [--client <ip>]  cek status blokir (dan SafeSearch untuk klien)
  list <whitelist|custom> [add|remove <entri>]
                         lihat/ubah whitelist atau blokir tambahan
  reset-password         set password admin dashboard (--generate untuk acak)
  render-config          tulis ulang config dnsdist & unbound dari saring.yaml
`

func main() {
	cfgPath := flag.String("c", "/etc/saring/saring.yaml", "path config")
	flag.Usage = func() { fmt.Fprint(os.Stderr, usage) }
	flag.Parse()
	if flag.NArg() < 1 {
		flag.Usage()
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	cmd, args := flag.Arg(0), flag.Args()[1:]
	var err error
	switch cmd {
	case "serve":
		err = cmdServe(ctx, *cfgPath)
	case "update":
		err = cmdUpdate(ctx, *cfgPath, args)
	case "check":
		err = cmdCheck(*cfgPath, args)
	case "list":
		err = cmdList(*cfgPath, args)
	case "reset-password":
		err = cmdResetPassword(*cfgPath, args)
	case "render-config":
		err = cmdRenderConfig(*cfgPath)
	default:
		flag.Usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "saring:", err)
		os.Exit(1)
	}
}
