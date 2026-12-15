package main

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ocsp"
)

const firstRequest = "MFUwUzBRME8wTTAJBgUrDgMCGgUABBTzGjU0NCSFqs5r%2BveVlEUVjX%2F3egQUbCf7hj1jeX0l88GDlWyDSh0vJtQCFGXRcEJCgrQrC%2F%2FkjFXnO%2F2jfmG5"
const secondRequest = "MFUwUzBRME8wTTAJBgUrDgMCGgUABBTzGjU0NCSFqs5r%2BveVlEUVjX%2F3egQUbCf7hj1jeX0l88GDlWyDSh0vJtQCFD7i5tZr4eDtrEmMbPJbta89EGGz"
const secondDER = "MFUwUzBRME8wTTAJBgUrDgMCGgUABBTzGjU0NCSFqs5r+veVlEUVjX/3egQUbCf7hj1jeX0l88GDlWyDSh0vJtQCFD7i5tZr4eDtrEmMbPJbta89EGGz"

func testServer(s *server) *httptest.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handleOCSP)
	return httptest.NewServer(cleanPathHandler(mux))
}

func TestExampleRequests(t *testing.T) {
	ts := testServer(&server{})
	defer ts.Close()

	noRedirect := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	firstURL := ts.URL + "/v1/mount/ocsp/" + firstRequest
	response, err := noRedirect.Get(firstURL)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusTemporaryRedirect {
		t.Fatalf("first request status = %d, want 307", response.StatusCode)
	}
	if strings.Contains(response.Header.Get("Location"), "//kj") {
		t.Fatalf("unclean redirect location: %s", response.Header.Get("Location"))
	}

	response, err = http.Get(firstURL)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(response.Body)
	response.Body.Close()
	if response.StatusCode != http.StatusBadRequest || !bytes.Equal(body, []byte{0x30, 0x03, 0x0a, 0x01, 0x01}) {
		t.Fatalf("redirected response = %d %x", response.StatusCode, body)
	}
	if response.Header.Get("Content-Type") != "application/ocsp-response" {
		t.Fatalf("unexpected content type %q", response.Header.Get("Content-Type"))
	}

	response, err = http.Get(ts.URL + "/v1/mount/ocsp/" + secondRequest)
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(response.Body)
	response.Body.Close()
	if response.StatusCode != http.StatusOK || !strings.Contains(string(body), "certificate status was not checked") {
		t.Fatalf("second response = %d %q", response.StatusCode, body)
	}
}

func TestMalformedAndRequestLimit(t *testing.T) {
	ts := testServer(&server{})
	defer ts.Close()
	valid, err := base64.StdEncoding.DecodeString(secondDER)
	if err != nil {
		t.Fatal(err)
	}
	signed := append(append([]byte(nil), valid...), 0xa0, 0x00)
	signed[1] += 2
	for _, tc := range []struct {
		name string
		url  string
		body []byte
	}{
		{"invalid DER", "/ocsp", []byte("not DER")},
		{"signed", "/ocsp", signed},
		{"oversized post", "/ocsp", bytes.Repeat([]byte{1}, 2048)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			response, err := http.Post(ts.URL+tc.url, "application/ocsp-request", bytes.NewReader(tc.body))
			if err != nil {
				t.Fatal(err)
			}
			body, _ := io.ReadAll(response.Body)
			response.Body.Close()
			if response.StatusCode != 400 || !bytes.Equal(body, []byte{0x30, 0x03, 0x0a, 0x01, 0x01}) {
				t.Fatalf("got %d %x", response.StatusCode, body)
			}
		})
	}
	for _, suffix := range []string{"%25%25", strings.Repeat("A", 2048), strings.ReplaceAll(secondDER, "/", "_")} {
		response, err := http.Get(ts.URL + "/ocsp/" + suffix)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(response.Body)
		response.Body.Close()
		if response.StatusCode != 400 || !bytes.Equal(body, []byte{0x30, 0x03, 0x0a, 0x01, 0x01}) {
			t.Fatalf("invalid GET got %d %x", response.StatusCode, body)
		}
	}
}

func TestOptionalSignedResponse(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test issuer"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := x509.ParseCertificate(certDER)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(42)}
	request, err := ocsp.CreateRequest(leaf, issuer, nil)
	if err != nil {
		t.Fatal(err)
	}
	ts := testServer(&server{issuer: issuer, key: key, ttl: time.Hour})
	defer ts.Close()
	response, err := http.Post(ts.URL+"/ocsp", "application/ocsp-request", bytes.NewReader(request))
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(response.Body)
	response.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ocsp.ParseResponse(body, issuer)
	if response.StatusCode != 200 || err != nil {
		t.Fatalf("signed response: HTTP %d, parse error %v", response.StatusCode, err)
	}
	if parsed.Status != ocsp.Good || parsed.SerialNumber.Cmp(leaf.SerialNumber) != 0 {
		t.Fatalf("unexpected signed status: %+v", parsed)
	}
}
