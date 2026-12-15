package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math/big"
	"net/http"
	"os"
	"path"
	"strings"
	"time"

	"golang.org/x/crypto/ocsp"
)

const maxRequestSize = 2048

type server struct {
	issuer  *x509.Certificate
	key     crypto.Signer
	revoked map[string]bool
	unknown map[string]bool
	ttl     time.Duration
}

func main() {
	listen := flag.String("listen", "127.0.0.1:8080", "HTTP listen address")
	issuerCertFile := flag.String("issuer-cert", "", "Issuer CA certificate PEM file (optional)")
	issuerKeyFile := flag.String("issuer-key", "", "Issuer CA private key PEM file (optional)")
	revoked := flag.String("revoked", "", "Comma-separated revoked certificate serial numbers")
	unknown := flag.String("unknown", "", "Comma-separated unknown certificate serial numbers")
	ttl := flag.Duration("ttl", time.Hour, "NextUpdate lifetime")
	flag.Parse()

	if (*issuerCertFile == "") != (*issuerKeyFile == "") {
		log.Fatal("-issuer-cert and -issuer-key must be provided together")
	}

	s := &server{
		revoked: parseSerialSet(*revoked),
		unknown: parseSerialSet(*unknown),
		ttl:     *ttl,
	}

	if *issuerCertFile != "" {
		issuer, err := loadCertificate(*issuerCertFile)
		if err != nil {
			log.Fatal(err)
		}
		s.issuer = issuer
	}
	if *issuerKeyFile != "" {
		key, err := loadSigner(*issuerKeyFile)
		if err != nil {
			log.Fatal(err)
		}
		s.key = key
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handleOCSP)
	log.Printf("OCSP test server listening on http://%s", *listen)
	log.Printf("GET /ocsp/<base64-DER>; POST /ocsp or / with binary DER body")
	log.Fatal(http.ListenAndServe(*listen, cleanPathHandler(mux)))
}

func cleanPathHandler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		originalPath := r.URL.Path
		cleanedPath := path.Clean(originalPath)
		if originalPath == "" {
			cleanedPath = "/"
		} else if originalPath[len(originalPath)-1] == '/' && cleanedPath != "/" {
			cleanedPath += "/"
		}
		if originalPath != cleanedPath {
			if r.URL.RawQuery != "" {
				cleanedPath += "?" + r.URL.RawQuery
			}
			http.Redirect(w, r, cleanedPath, http.StatusTemporaryRedirect)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *server) handleOCSP(w http.ResponseWriter, r *http.Request) {
	der, err := readRequest(r)
	if err != nil {
		log.Printf("failed to DER decode OCSP request: %v", err)
		writeMalformed(w)
		return
	}

	req, err := parseRequest(der)
	if err != nil {
		log.Printf("malformed OCSP request: %v", err)
		writeMalformed(w)
		return
	}

	if s.issuer == nil || s.key == nil {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		fmt.Fprintln(w, "OCSP request parsed successfully; certificate status was not checked")
		return
	}

	serial := canonicalSerial(req.SerialNumber)
	status := ocsp.Good
	var revokedAt time.Time
	var reason int
	if s.unknown[serial] {
		status = ocsp.Unknown
	} else if s.revoked[serial] {
		status = ocsp.Revoked
		revokedAt = time.Now().UTC().Truncate(time.Second)
		reason = ocsp.Unspecified
	}

	now := time.Now().UTC().Truncate(time.Second)
	template := ocsp.Response{
		Status:             status,
		SerialNumber:       req.SerialNumber,
		ThisUpdate:         now,
		ProducedAt:         now,
		NextUpdate:         now.Add(s.ttl),
		RevokedAt:          revokedAt,
		RevocationReason:   reason,
		IssuerHash:         req.HashAlgorithm,
		SignatureAlgorithm: signatureAlgorithm(s.key),
	}

	if !req.HashAlgorithm.Available() {
		req.HashAlgorithm = crypto.SHA1
	}
	template.IssuerHash = req.HashAlgorithm

	response, err := ocsp.CreateResponse(s.issuer, s.issuer, template, s.key)
	if err != nil {
		log.Printf("create response: %v", err)
		writeOCSPStatus(w, ocsp.InternalError)
		return
	}

	w.Header().Set("Content-Type", "application/ocsp-response")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(response)
}

func readRequest(r *http.Request) ([]byte, error) {
	if r.Method == http.MethodPost {
		body := io.LimitReader(r.Body, maxRequestSize)
		der, err := io.ReadAll(body)
		if err != nil {
			return nil, err
		}
		if len(der) >= maxRequestSize {
			return nil, errors.New("OCSP request too large")
		}
		return der, nil
	}

	if r.Method != http.MethodGet {
		return nil, fmt.Errorf("method %s is not supported", r.Method)
	}
	const prefix = "/ocsp/"
	index := strings.Index(r.URL.Path, prefix)
	if index < 0 {
		return nil, errors.New("missing OCSP request path")
	}
	encoded := r.URL.Path[index+len(prefix):]
	if encoded == "" {
		return nil, errors.New("missing base64-encoded OCSP request")
	}
	if len(encoded) >= maxRequestSize {
		return nil, errors.New("request is too large")
	}
	return base64.StdEncoding.DecodeString(encoded)
}

func parseRequest(der []byte) (*ocsp.Request, error) {
	var request struct {
		TBSRequest        asn1.RawValue
		OptionalSignature asn1.RawValue `asn1:"explicit,tag:0,optional"`
	}
	rest, err := asn1.Unmarshal(der, &request)
	if err != nil {
		return nil, err
	}
	if len(rest) > 0 {
		return nil, errors.New("trailing data in OCSP request")
	}
	if len(request.OptionalSignature.FullBytes) > 0 {
		return nil, errors.New("signed OCSP requests are not supported")
	}
	return ocsp.ParseRequest(der)
}

func writeMalformed(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/ocsp-response")
	w.WriteHeader(http.StatusBadRequest)
	if _, err := w.Write([]byte{0x30, 0x03, 0x0a, 0x01, 0x01}); err != nil {
		log.Printf("write malformed OCSP response: %v", err)
	}
}

func writeOCSPStatus(w http.ResponseWriter, status ocsp.ResponseStatus) {
	// An error OCSP response is a DER SEQUENCE containing only the
	// responseStatus ENUMERATED value.
	response := []byte{0x30, 0x03, 0x0a, 0x01, byte(status)}
	w.Header().Set("Content-Type", "application/ocsp-response")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(response)
}

func signatureAlgorithm(key crypto.Signer) x509.SignatureAlgorithm {
	switch key := key.(type) {
	case *rsa.PrivateKey:
		return x509.SHA256WithRSA
	case *ecdsa.PrivateKey:
		switch key.Curve {
		case elliptic.P384():
			return x509.ECDSAWithSHA384
		case elliptic.P521():
			return x509.ECDSAWithSHA512
		default:
			return x509.ECDSAWithSHA256
		}
	case ed25519.PrivateKey:
		return x509.PureEd25519
	default:
		return x509.SHA256WithRSA
	}
}

func loadCertificate(path string) (*x509.Certificate, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("%s does not contain PEM data", path)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, err
	}
	return cert, nil
}

func loadSigner(path string) (crypto.Signer, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("%s does not contain PEM data", path)
	}

	if key, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		return signer(key)
	}
	if key, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	if key, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	return nil, fmt.Errorf("unsupported private key format")
}

func signer(key any) (crypto.Signer, error) {
	s, ok := key.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("private key type %T does not implement crypto.Signer", key)
	}
	return s, nil
}

func parseSerialSet(value string) map[string]bool {
	set := make(map[string]bool)
	for _, item := range strings.Split(value, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		serial, ok := new(big.Int).SetString(strings.ReplaceAll(item, ":", ""), 16)
		if ok {
			set[serial.Text(16)] = true
		}
	}
	return set
}

func canonicalSerial(serial *big.Int) string {
	return serial.Text(16)
}
