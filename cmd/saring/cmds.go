package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"path/filepath"

	"github.com/bunrarukenzi/SaringDNS/internal/config"
	"github.com/bunrarukenzi/SaringDNS/internal/lists"
	"github.com/bunrarukenzi/SaringDNS/internal/render"
	"github.com/bunrarukenzi/SaringDNS/internal/safesearch"
	"github.com/bunrarukenzi/SaringDNS/internal/state"
	"github.com/bunrarukenzi/SaringDNS/internal/updater"
)

func openUpdater(cfgPath string) (*config.Config, *updater.Updater, error) {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return nil, nil, err
	}
	st, err := state.Open(filepath.Join(cfg.Paths.DataDir, "state.json"))
	if err != nil {
		return nil, nil, err
	}
	return cfg, &updater.Updater{Cfg: cfg, State: st}, nil
}

func cmdUpdate(ctx context.Context, cfgPath string, args []string) error {
	fs := flag.NewFlagSet("update", flag.ContinueOnError)
	force := fs.Bool("force", false, "terima walau jumlah domain turun drastis")
	accept := fs.Bool("accept", false, "aktifkan daftar yang tertahan")
	if err := fs.Parse(args); err != nil {
		return err
	}
	_, u, err := openUpdater(cfgPath)
	if err != nil {
		return err
	}
	var r updater.Result
	if *accept {
		r, err = u.AcceptPending(ctx)
	} else {
		r, err = u.Run(ctx, *force)
	}
	switch {
	case err != nil:
		return err
	case r.NotModified:
		fmt.Println("daftar tidak berubah sejak update terakhir")
	default:
		fmt.Printf("aktif: %d domain (tidak valid %d, duplikat %d, public suffix ditolak %d)\n", r.Count, r.Stats.Invalid, r.Stats.Duplicate, r.Stats.PublicSuffix)
	}
	return nil
}

func cmdCheck(cfgPath string, args []string) error {
	usage := errors.New("pemakaian: saring check <domain> [--client <ip>]")
	var client string
	if len(args) == 3 && args[1] == "--client" {
		client, args = args[2], args[:1]
	}
	if len(args) != 1 {
		return usage
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return err
	}
	v, err := lists.Check(cfg.Paths.DataDir, args[0])
	if err != nil {
		return err
	}
	fmt.Println(v)
	if client != "" {
		a, err := netip.ParseAddr(client)
		if err != nil {
			return fmt.Errorf("IP klien tidak sah: %s", client)
		}
		if t, ok := safesearch.Lookup(cfg.SafeSearch, a, args[0]); ok {
			fmt.Printf("SafeSearch → %s\n", t)
		} else {
			fmt.Println("SafeSearch tidak berlaku untuk klien ini")
		}
	}
	return nil
}

func cmdRenderConfig(cfgPath string) error {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return err
	}
	if err := render.PrepareData(cfg.Paths.DataDir); err != nil {
		return err
	}
	if err := lists.Rebuild(cfg.Paths.DataDir); err != nil {
		return err
	}
	return render.WriteConfigs(cfg)
}

func cmdList(cfgPath string, args []string) error {
	if len(args) != 1 && len(args) != 3 {
		return errors.New("pemakaian: saring list <whitelist|custom> [add|remove <entri>]")
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return err
	}
	k := lists.Kind(args[0])
	if len(args) == 1 {
		es, err := lists.List(cfg.Paths.DataDir, k)
		for _, e := range es {
			fmt.Println(e)
		}
		return err
	}
	switch args[1] {
	case "add":
		return lists.Add(cfg.Paths.DataDir, k, args[2])
	case "remove":
		return lists.Remove(cfg.Paths.DataDir, k, args[2])
	}
	return errors.New("aksi harus add atau remove")
}
