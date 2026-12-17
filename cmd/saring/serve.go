package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/term"

	"github.com/bunrarukenzi/SaringDNS/internal/auth"
	"github.com/bunrarukenzi/SaringDNS/internal/config"
	"github.com/bunrarukenzi/SaringDNS/internal/serve"
	"github.com/bunrarukenzi/SaringDNS/internal/state"
)

func cmdServe(ctx context.Context, cfgPath string) error {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return err
	}
	return serve.Run(ctx, cfg, cfgPath, serve.Options{})
}

// cmdResetPassword: dari terminal ditanya dua kali; dari pipe dibaca satu
// baris stdin; --generate membuat password acak dan mencetaknya.
func cmdResetPassword(cfgPath string, args []string) error {
	fs := flag.NewFlagSet("reset-password", flag.ContinueOnError)
	gen := fs.Bool("generate", false, "buat password acak dan cetak")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return err
	}
	var pw string
	switch {
	case *gen:
		pw = auth.RandomPassword()
	case term.IsTerminal(int(os.Stdin.Fd())):
		fmt.Fprint(os.Stderr, "Password baru (min 12 karakter): ")
		a, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return err
		}
		fmt.Fprint(os.Stderr, "Ulangi: ")
		b, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return err
		}
		if string(a) != string(b) {
			return errors.New("password tidak sama")
		}
		pw = string(a)
	default:
		line, err := bufio.NewReader(os.Stdin).ReadString('\n')
		if err != nil && line == "" {
			return errors.New("tidak ada password di stdin")
		}
		pw = strings.TrimRight(line, "\r\n")
	}
	h, err := auth.HashPassword(pw)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(cfg.Paths.DataDir, 0o750); err != nil {
		return err
	}
	st, err := state.Open(filepath.Join(cfg.Paths.DataDir, "state.json"))
	if err != nil {
		return err
	}
	if err := st.Mutate(func(s *state.State) { s.PasswordHash = h }); err != nil {
		return err
	}
	if *gen {
		fmt.Println(pw)
	}
	fmt.Fprintln(os.Stderr, "password admin diperbarui; restart saring agar sesi lama keluar: systemctl restart saring")
	return nil
}
