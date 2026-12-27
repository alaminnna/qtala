# QTala Go Binding (`bindings/go`)

cgo wrapper over `libqtala_ffi` using opaque, zeroize-on-drop handles.

## Status (honest)

- Prebuilt static library layout is configured per `GOOS`/`GOARCH` in [`cgo_flags.go`](cgo_flags.go).
- **Prebuilt static libs:** distributed via GitHub Releases (`v0.10.2`+) rather than committed to git.
- **Local build:** run `bash ./build-libs.sh` to build `lib/<os>-<arch>/libqtala_ffi.a` for your host.
- Not yet independently audited (`v0.10.2`, not `1.0`).

## Install & build

```bash
go get github.com/alaminnna/qtala/bindings/go
```

To build the static library locally for your host platform:

```bash
cd bindings/go
bash ./build-libs.sh
CGO_ENABLED=1 go test -v ./...
```

## Quick start

```go
pub, sec, err := qtala.GenerateKeypair(qtala.LevelMax) // default: Triple Seal
pkh, _ := qtala.ImportPublicKey(pub)
defer pkh.Close()
skh, _ := qtala.ImportSecretKey(sec)
defer skh.Close()

ct, _ := pkh.Encrypt([]byte("hello quantum-safe world"))
pt, _ := skh.Decrypt(ct)
```

License: MIT OR Apache-2.0.
