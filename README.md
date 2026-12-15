# OCSP Test Server

A standalone diagnostic for reproducing Vault's OCSP request path cleaning and parsing behavior without issuing or validating certificates.

Without issuer files, it returns HTTP 200 with a **plain-text diagnostic** for a parseable request. This is not an OCSP response and does not indicate whether a certificate is valid or revoked. Malformed requests receive Vault's HTTP 400 and DER-encoded malformed OCSP response. It can optionally return signed OCSP responses when both issuer files are provided.

Like Vault, this diagnostic cleans the decoded URL path and returns HTTP 307 if it changes. Following that redirect can corrupt a Base64 request containing consecutive encoded slashes (`%2F%2F`). This diagnostic does not reproduce Vault's full routing, storage, issuer selection, authentication, or deployment proxies.

## Run

```sh
GOTOOLCHAIN=local CGO_ENABLED=1 go run -ldflags='-linkmode=external' .
```

Optional signed-response mode:

```sh
go run . -issuer-cert issuer.pem -issuer-key issuer-key.pem
```

## Options

- `-listen` — HTTP listen address (default `127.0.0.1:8080`)
- `-issuer-cert` — optional issuer CA certificate PEM file, requires `-issuer-key`
- `-issuer-key` — optional issuer CA private key PEM file, requires `-issuer-cert`
- `-revoked` — comma-separated revoked serial numbers
- `-unknown` — comma-separated unknown serial numbers
- `-ttl` — `NextUpdate` lifetime (default `1h`)

Serial numbers may be hexadecimal with or without colon separators, for example:

```sh
go run . \
  -issuer-cert issuer.pem \
  -issuer-key issuer-key.pem \
  -revoked 01:2A:FF,1234 \
  -unknown 99
```

## Protocol

- `POST /` or `POST /ocsp` with the DER request body
- `GET /ocsp/<URL-encoded-base64-DER-request>`; a mount prefix such as `/v1/pki` is also accepted.

For example:

```sh
curl -i 'http://127.0.0.1:8080/ocsp/MFUwUzBRME8wTTAJBgUrDgMCGgUABBTzGjU0NCSFqs5r%2BveVlEUVjX%2F3egQUbCf7hj1jeX0l88GDlWyDSh0vJtQCFGXRcEJCgrQrC%2F%2FkjFXnO%2F2jfmG5'
curl -iL 'http://127.0.0.1:8080/ocsp/MFUwUzBRME8wTTAJBgUrDgMCGgUABBTzGjU0NCSFqs5r%2BveVlEUVjX%2F3egQUbCf7hj1jeX0l88GDlWyDSh0vJtQCFGXRcEJCgrQrC%2F%2FkjFXnO%2F2jfmG5'
curl -i 'http://127.0.0.1:8080/ocsp/MFUwUzBRME8wTTAJBgUrDgMCGgUABBTzGjU0NCSFqs5r%2BveVlEUVjX%2F3egQUbCf7hj1jeX0l88GDlWyDSh0vJtQCFD7i5tZr4eDtrEmMbPJbta89EGGz'
```

The first request returns 307; following the redirect returns 400. The final request returns the parse-success diagnostic.
