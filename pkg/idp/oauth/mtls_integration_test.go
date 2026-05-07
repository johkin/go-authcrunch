// Copyright 2022 Paul Greenberg greenpau@outlook.com
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package oauth

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	jwtlib "github.com/golang-jwt/jwt/v5"
	"github.com/greenpau/go-authcrunch/pkg/requests"
	logutil "github.com/greenpau/go-authcrunch/pkg/util/log"
)

func TestMTLSClientAuthTokenExchange(t *testing.T) {
	caPEM, caKeyPEM, err := generateCA()
	if err != nil {
		t.Fatalf("generate ca: %v", err)
	}

	serverCertPEM, serverKeyPEM, err := generateSignedCert(caPEM, caKeyPEM, "mock-idp-server", false)
	if err != nil {
		t.Fatalf("generate server cert: %v", err)
	}

	clientCertPEM, clientKeyPEM, err := generateSignedCert(caPEM, caKeyPEM, "authcrunch-client", true)
	if err != nil {
		t.Fatalf("generate client cert: %v", err)
	}

	serverTLSCert, err := tls.X509KeyPair(serverCertPEM, serverKeyPEM)
	if err != nil {
		t.Fatalf("load server cert pair: %v", err)
	}

	clientCAPool := x509.NewCertPool()
	if ok := clientCAPool.AppendCertsFromPEM(caPEM); !ok {
		t.Fatal("append ca to client cert pool")
	}

	var tokenCalls int32
	var tokenClientCertSeen int32

	mux := http.NewServeMux()
	server := httptest.NewUnstartedServer(mux)
	server.TLS = &tls.Config{
		Certificates: []tls.Certificate{serverTLSCert},
		ClientCAs:    clientCAPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}
	server.StartTLS()
	defer server.Close()

	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"authorization_endpoint": server.URL + "/authorize",
			"token_endpoint":         server.URL + "/token",
			"jwks_uri":              server.URL + "/jwks",
		})
	})

	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{}})
	})

	accessToken, err := buildUnsignedParsableToken(map[string]any{
		"sub":   "alice",
		"email": "alice@example.com",
		"name":  "Alice Doe",
	})
	if err != nil {
		t.Fatalf("build access token: %v", err)
	}

	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&tokenCalls, 1)
		if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
			atomic.StoreInt32(&tokenClientCertSeen, 1)
		}

		if err := r.ParseForm(); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		if got := r.Form.Get("client_id"); got != "go-authcrunch-client" {
			http.Error(w, fmt.Sprintf("unexpected client_id: %s", got), http.StatusBadRequest)
			return
		}

		if got := r.Form.Get("client_secret"); got != "" {
			http.Error(w, "client_secret must be empty in mTLS flow", http.StatusBadRequest)
			return
		}

		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": accessToken,
			"token_type":   "Bearer",
		})
	})

	certDir := t.TempDir()
	clientCertFile := filepath.Join(certDir, "client.crt")
	clientKeyFile := filepath.Join(certDir, "client.key")
	if err := os.WriteFile(clientCertFile, clientCertPEM, 0o600); err != nil {
		t.Fatalf("write client cert: %v", err)
	}
	if err := os.WriteFile(clientKeyFile, clientKeyPEM, 0o600); err != nil {
		t.Fatalf("write client key: %v", err)
	}

	prv, err := NewIdentityProvider(&Config{
		Name:                  "mock-idp",
		Realm:                 "local",
		Driver:                "generic",
		ClientID:              "go-authcrunch-client",
		MTLSClientAuthEnabled: true,
		MTLSClientCertFile:    clientCertFile,
		MTLSClientKeyFile:     clientKeyFile,
		BaseAuthURL:           server.URL,
		MetadataURL:           server.URL + "/.well-known/openid-configuration",
		RequiredTokenFields:   []string{"access_token"},
		TLSInsecureSkipVerify: true,
		KeyVerificationDisabled: true,
	}, logutil.NewLogger())
	if err != nil {
		t.Fatalf("new provider: %v", err)
	}
	if err := prv.Configure(); err != nil {
		t.Fatalf("configure provider: %v", err)
	}

	req1 := requests.Request{
		Upstream: requests.Upstream{
			BaseURL:   "https://portal.example.com",
			BasePath:  "/auth",
			Method:    "oauth",
			Realm:     "local",
			SessionID: "session-1",
			Request:   must(http.NewRequest(http.MethodGet, "/login", nil)),
		},
	}
	if err := prv.Authenticate(&req1); err != nil {
		t.Fatalf("start oauth flow: %v", err)
	}

	redirectURL, err := url.Parse(req1.Response.RedirectURL)
	if err != nil {
		t.Fatalf("parse redirect url: %v", err)
	}
	state := redirectURL.Query().Get("state")
	if state == "" {
		t.Fatal("missing state in redirect url")
	}

	req2 := requests.Request{
		Upstream: requests.Upstream{
			BaseURL:   "https://portal.example.com",
			BasePath:  "/auth",
			Method:    "oauth",
			Realm:     "local",
			SessionID: "session-1",
			Request:   must(http.NewRequest(http.MethodGet, "/authorization-code-callback?code=abc123&state="+state, nil)),
		},
	}
	if err := prv.Authenticate(&req2); err != nil {
		t.Fatalf("finish oauth flow: %v", err)
	}

	if got := atomic.LoadInt32(&tokenCalls); got != 1 {
		t.Fatalf("expected 1 token call, got %d", got)
	}
	if got := atomic.LoadInt32(&tokenClientCertSeen); got != 1 {
		t.Fatal("expected token endpoint to receive client certificate")
	}
	if req2.Response.Code != http.StatusOK {
		t.Fatalf("unexpected response code: %d", req2.Response.Code)
	}
}

func TestMTLSClientAuthTokenExchangeFailsWithoutClientCert(t *testing.T) {
	caPEM, caKeyPEM, err := generateCA()
	if err != nil {
		t.Fatalf("generate ca: %v", err)
	}

	serverCertPEM, serverKeyPEM, err := generateSignedCert(caPEM, caKeyPEM, "mock-idp-server", false)
	if err != nil {
		t.Fatalf("generate server cert: %v", err)
	}

	serverTLSCert, err := tls.X509KeyPair(serverCertPEM, serverKeyPEM)
	if err != nil {
		t.Fatalf("load server cert pair: %v", err)
	}

	clientCAPool := x509.NewCertPool()
	if ok := clientCAPool.AppendCertsFromPEM(caPEM); !ok {
		t.Fatal("append ca to client cert pool")
	}

	mux := http.NewServeMux()
	server := httptest.NewUnstartedServer(mux)
	server.TLS = &tls.Config{
		Certificates: []tls.Certificate{serverTLSCert},
		ClientCAs:    clientCAPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}
	server.StartTLS()
	defer server.Close()

	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"authorization_endpoint": server.URL + "/authorize",
			"token_endpoint":         server.URL + "/token",
			"jwks_uri":              server.URL + "/jwks",
		})
	})

	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{}})
	})

	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("token handler should not be reached with untrusted client cert")
	})

	rogueCAPEM, rogueCAKeyPEM, err := generateCA()
	if err != nil {
		t.Fatalf("generate rogue ca: %v", err)
	}
	rogueClientCertPEM, rogueClientKeyPEM, err := generateSignedCert(rogueCAPEM, rogueCAKeyPEM, "rogue-client", true)
	if err != nil {
		t.Fatalf("generate rogue client cert: %v", err)
	}

	certDir := t.TempDir()
	clientCertFile := filepath.Join(certDir, "rogue-client.crt")
	clientKeyFile := filepath.Join(certDir, "rogue-client.key")
	if err := os.WriteFile(clientCertFile, rogueClientCertPEM, 0o600); err != nil {
		t.Fatalf("write rogue client cert: %v", err)
	}
	if err := os.WriteFile(clientKeyFile, rogueClientKeyPEM, 0o600); err != nil {
		t.Fatalf("write rogue client key: %v", err)
	}

	prv, err := NewIdentityProvider(&Config{
		Name:                  "mock-idp-no-cert",
		Realm:                 "local",
		Driver:                "generic",
		ClientID:              "go-authcrunch-client",
		MTLSClientAuthEnabled: true,
		MTLSClientCertFile:    clientCertFile,
		MTLSClientKeyFile:     clientKeyFile,
		BaseAuthURL:           server.URL,
		MetadataURL:           server.URL + "/.well-known/openid-configuration",
		RequiredTokenFields:   []string{"access_token"},
		TLSInsecureSkipVerify: true,
		KeyVerificationDisabled: true,
	}, logutil.NewLogger())
	if err != nil {
		t.Fatalf("new provider: %v", err)
	}
	if err := prv.Configure(); err == nil {
		t.Fatalf("expected provider configure to fail when using untrusted client cert")
	}
}

func generateCA() ([]byte, []byte, error) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, nil, err
	}

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName: "go-authcrunch-test-ca",
		},
		NotBefore:             time.Now().Add(-1 * time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		IsCA:                  true,
		BasicConstraintsValid: true,
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, template, template, &privateKey.PublicKey, privateKey)
	if err != nil {
		return nil, nil, err
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: derBytes})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(privateKey)})
	return certPEM, keyPEM, nil
}

func generateSignedCert(caPEM, caKeyPEM []byte, cn string, client bool) ([]byte, []byte, error) {
	caBlock, _ := pem.Decode(caPEM)
	if caBlock == nil {
		return nil, nil, fmt.Errorf("decode ca cert pem")
	}
	caCert, err := x509.ParseCertificate(caBlock.Bytes)
	if err != nil {
		return nil, nil, err
	}

	caKeyBlock, _ := pem.Decode(caKeyPEM)
	if caKeyBlock == nil {
		return nil, nil, fmt.Errorf("decode ca key pem")
	}
	caKey, err := x509.ParsePKCS1PrivateKey(caKeyBlock.Bytes)
	if err != nil {
		return nil, nil, err
	}

	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, nil, err
	}

	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject: pkix.Name{
			CommonName: cn,
		},
		NotBefore: time.Now().Add(-1 * time.Hour),
		NotAfter:  time.Now().Add(24 * time.Hour),
		KeyUsage:  x509.KeyUsageDigitalSignature,
	}

	if client {
		template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	} else {
		template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, template, caCert, &privateKey.PublicKey, caKey)
	if err != nil {
		return nil, nil, err
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: derBytes})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(privateKey)})
	return certPEM, keyPEM, nil
}

func buildUnsignedParsableToken(claims map[string]any) (string, error) {
	tok := jwtlib.NewWithClaims(jwtlib.SigningMethodHS256, jwtlib.MapClaims(claims))
	return tok.SignedString([]byte("integration-test-secret"))
}
