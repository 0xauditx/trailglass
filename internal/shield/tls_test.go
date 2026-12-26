package shield

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/0xauditx/trailglass/internal/fingerprint"
)

func TestReloadLiveTLS(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := filepath.Join(dir, "cert"), filepath.Join(dir, "key")
	roots := x509.NewCertPool()
	issue := func(serial int64) ([]byte, []byte) {
		t.Helper()
		pub, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		leaf := &x509.Certificate{SerialNumber: big.NewInt(serial), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}}
		der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, pub, key)
		if err != nil {
			t.Fatal(err)
		}
		cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		if !roots.AppendCertsFromPEM(cert) {
			t.Fatal("bad test certificate")
		}
		private, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		return cert, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private})
	}
	write := func(name string, data []byte) {
		t.Helper()
		if err := os.WriteFile(name, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	certA, keyA := issue(1)
	certB, keyB := issue(2)
	write(certPath, certA)
	write(keyPath, keyA)
	reload, err := NewCertReloader(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	srv := Server("", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, JA4(r)) }))
	srv.TLSConfig.GetCertificate = reload.GetCertificate
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- srv.ServeTLS(ln, "", "") }()
	defer func() {
		if err := srv.Close(); err != nil {
			t.Error(err)
		}
		if err := <-done; !errors.Is(err, http.ErrServerClosed) {
			t.Error(err)
		}
	}()
	client := func() *http.Client {
		return &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}, ForceAttemptHTTP2: true}, Timeout: 3 * time.Second}
	}
	check := func(c *http.Client, want int64) {
		t.Helper()
		resp, err := c.Get("https://" + ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		data, err := io.ReadAll(resp.Body)
		if err != nil || !fingerprint.ParseJA4(string(data)).Valid || resp.ProtoMajor != 2 || resp.TLS.PeerCertificates[0].SerialNumber.Int64() != want {
			t.Fatalf("unexpected JA4, protocol or certificate for serial %d", want)
		}
	}
	existing, fresh := client(), client()
	defer existing.CloseIdleConnections()
	defer fresh.CloseIdleConnections()
	check(existing, 1)
	write(certPath, certB)
	if reload.Reload() == nil {
		t.Fatal("accepted mismatched key")
	}
	check(fresh, 1)
	fresh.CloseIdleConnections()
	write(keyPath, keyB)
	if err := reload.Reload(); err != nil {
		t.Fatal(err)
	}
	check(fresh, 2)
	check(existing, 1)
}
