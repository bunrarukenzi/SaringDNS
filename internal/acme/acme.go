// Package acme mengurus sertifikat Let's Encrypt untuk DoH/DoT dnsdist
// dengan tantangan HTTP-01 yang dijawab server port 80 milik saring.
package acme

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"

	"golang.org/x/crypto/acme"

	"github.com/bunrarukenzi/SaringDNS/internal/fsutil"
)

const challengePrefix = "/.well-known/acme-challenge/"

// Challenges menyimpan jawaban HTTP-01 yang sedang berjalan.
type Challenges struct {
	mu sync.Mutex
	m  map[string]string
}

// Set menyimpan keyAuth untuk token.
func (c *Challenges) Set(token, keyAuth string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil {
		c.m = map[string]string{}
	}
	c.m[token] = keyAuth
}

// Delete menghapus token.
func (c *Challenges) Delete(token string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.m, token)
}

// Wrap menjawab /.well-known/acme-challenge/<token>; path lain diteruskan ke
// next (nil = 404).
func (c *Challenges) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if tok, ok := strings.CutPrefix(r.URL.Path, challengePrefix); ok {
			c.mu.Lock()
			v, found := c.m[tok]
			c.mu.Unlock()
			if !found {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "text/plain")
			w.Write([]byte(v))
			return
		}
		if next == nil {
			http.NotFound(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// Issuer menerbitkan sertifikat untuk satu host.
type Issuer interface {
	Issue(ctx context.Context, host string) (certPEM, keyPEM []byte, err error)
}

// LE menerbitkan sertifikat lewat server ACME (Let's Encrypt) dengan HTTP-01.
type LE struct {
	Directory  string
	Email      string
	AccountKey string // file kunci akun (dibuat 0600 bila belum ada)
	Ch         *Challenges
}

func (l *LE) accountKey() (*ecdsa.PrivateKey, error) {
	if b, err := os.ReadFile(l.AccountKey); err == nil {
		blk, _ := pem.Decode(b)
		if blk == nil {
			return nil, errors.New("kunci akun ACME rusak: " + l.AccountKey)
		}
		return x509.ParseECPrivateKey(blk.Bytes)
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, _ := x509.MarshalECPrivateKey(k)
	if err := fsutil.WriteAtomic(l.AccountKey, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		return nil, err
	}
	return k, nil
}

// Issue menjalankan alur ACME lengkap untuk host.
func (l *LE) Issue(ctx context.Context, host string) ([]byte, []byte, error) {
	ak, err := l.accountKey()
	if err != nil {
		return nil, nil, err
	}
	cl := &acme.Client{Key: ak, DirectoryURL: l.Directory, UserAgent: "saring"}
	acct := &acme.Account{}
	if l.Email != "" {
		acct.Contact = []string{"mailto:" + l.Email}
	}
	if _, err := cl.Register(ctx, acct, acme.AcceptTOS); err != nil && !errors.Is(err, acme.ErrAccountAlreadyExists) {
		return nil, nil, fmt.Errorf("daftar akun: %w", err)
	}
	order, err := cl.AuthorizeOrder(ctx, acme.DomainIDs(host))
	if err != nil {
		return nil, nil, fmt.Errorf("order: %w", err)
	}
	for _, u := range order.AuthzURLs {
		if err := l.authorize(ctx, cl, u); err != nil {
			return nil, nil, err
		}
	}
	if order, err = cl.WaitOrder(ctx, order.URI); err != nil {
		return nil, nil, fmt.Errorf("tunggu order: %w", err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: []string{host}}, key)
	if err != nil {
		return nil, nil, err
	}
	ders, _, err := cl.CreateOrderCert(ctx, order.FinalizeURL, csr, true)
	if err != nil {
		return nil, nil, fmt.Errorf("terbitkan sertifikat: %w", err)
	}
	var chain []byte
	for _, d := range ders {
		chain = append(chain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: d})...)
	}
	kd, _ := x509.MarshalECPrivateKey(key)
	return chain, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd}), nil
}

func (l *LE) authorize(ctx context.Context, cl *acme.Client, url string) error {
	z, err := cl.GetAuthorization(ctx, url)
	if err != nil {
		return err
	}
	if z.Status == acme.StatusValid {
		return nil
	}
	var chal *acme.Challenge
	for _, c := range z.Challenges {
		if c.Type == "http-01" {
			chal = c
		}
	}
	if chal == nil {
		return errors.New("server ACME tidak menawarkan http-01")
	}
	ka, err := cl.HTTP01ChallengeResponse(chal.Token)
	if err != nil {
		return err
	}
	l.Ch.Set(chal.Token, ka)
	defer l.Ch.Delete(chal.Token)
	if _, err := cl.Accept(ctx, chal); err != nil {
		return fmt.Errorf("terima tantangan: %w", err)
	}
	if _, err := cl.WaitAuthorization(ctx, z.URI); err != nil {
		return fmt.Errorf("validasi %s gagal (port 80 terjangkau dari internet?): %w", z.Identifier.Value, err)
	}
	return nil
}
