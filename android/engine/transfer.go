package main

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"os"
	"slices"

	"golang.org/x/text/unicode/norm"
	"hvpn/core"
)

// Wire format shared with macos/App/Transfer.swift. The encrypted file is
// independent of the device's Keystore. No password in argv, logs or storage.
const magic = "HVPN\x01"
const plainMagic = "HVPN\x02"
const headerSize = len(magic) + 16
const transferLimit = 192 << 20
const catalogLimit = 10 << 20

var badArchive = errors.New("invalid archive")

func archiveCipher(header []byte, password string) (cipher.AEAD, error) {
	key, err := pbkdf2.Key(sha256.New, norm.NFC.String(password), header[len(magic):], 600000, 32)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}
func encrypt(data []byte, password string) ([]byte, error) {
	if len(data) == 0 || len(data) > transferLimit || password == "" {
		return nil, badArchive
	}
	prefix := make([]byte, headerSize+12, headerSize+12+len(data)+16)
	copy(prefix, magic)
	rand.Read(prefix[len(magic):])
	header := prefix[:headerSize]
	box, err := archiveCipher(header, password)
	if err != nil {
		return nil, err
	}
	return box.Seal(prefix, prefix[headerSize:], data, header), nil
}
func decrypt(data []byte, password string) ([]byte, error) {
	if password == "" || len(data) <= headerSize+28 || len(data) > transferLimit+headerSize+28 || string(data[:len(magic)]) != magic {
		return nil, badArchive
	}
	header := data[:headerSize]
	box, err := archiveCipher(header, password)
	if err != nil {
		return nil, err
	}
	ciphertext := data[headerSize+12:]
	return box.Open(ciphertext[:0], data[headerSize:headerSize+12], ciphertext, header)
}

// Plain .hvpn: a distinct marker, SHA-256 for accidental corruption, then
// the same catalog as v1. A checksum does not authenticate the sender.
func packPlain(data []byte) ([]byte, error) {
	if len(data) == 0 || len(data) > transferLimit {
		return nil, badArchive
	}
	digest := sha256.Sum256(data)
	out := make([]byte, 0, len(plainMagic)+sha256.Size+len(data))
	out = append(out, plainMagic...)
	out = append(out, digest[:]...)
	return append(out, data...), nil
}

func unpackPlain(data []byte) ([]byte, error) {
	const offset = len(plainMagic) + sha256.Size
	if len(data) <= offset || len(data) > transferLimit+offset || !bytes.HasPrefix(data, []byte(plainMagic)) {
		return nil, badArchive
	}
	digest := sha256.Sum256(data[offset:])
	if !bytes.Equal(digest[:], data[len(plainMagic):offset]) {
		return nil, badArchive
	}
	return data[offset:], nil
}

// Exercise the actual configuration parser before accepting a preview.
// This private core never opens a tunnel. Geo references were validated
// against the supported catalog in readRules. Their databases are loaded
// only by the live engine when the rules are applied.
func validateTransfer(raw []byte) error {
	var cfg config
	if json.Unmarshal(raw, &cfg) != nil {
		return badArchive
	}
	external := func(s string) bool { return geoPattern.MatchString(s) }
	for i := range cfg.Sets {
		r := &cfg.Sets[i]
		r.Via = slices.DeleteFunc(r.Via, external)
		r.Ignore = slices.DeleteFunc(r.Ignore, external)
		r.Block = slices.DeleteFunc(r.Block, external)
	}
	c, err := core.New(core.Config{}, nil, nil)
	if err != nil {
		return err
	}
	defer c.Close()
	e := engine{core: c, up: &uplink{}, geo: map[string]core.Set{}}
	return e.apply(cfg)
}

// A short-lived process handles one transfer. In particular, a large optional
// desktop database is checked but never sent over the Android UI bridge.
func transfer(input io.Reader, output io.Writer) int {
	reader := bufio.NewReaderSize(input, 32<<10)
	// Only the app writes this JSON line. Archive bytes follow separately.
	line, err := reader.ReadBytes('\n')
	var request struct {
		Op, Password   string
		StageDatabases bool
	}
	if err != nil || json.Unmarshal(line, &request) != nil {
		return 1
	}
	clear(line)
	// Never infer plaintext export from a missing password.
	if (request.Op == "seal" || request.Op == "open") != (request.Password != "") {
		return 1
	}
	var result []byte
	if request.Op == "activate" {
		// Only a single entry already decrypted by Android Keystore can
		// enter this private pipe. Never start the restored profile here.
		raw, e := io.ReadAll(io.LimitReader(reader, catalogLimit+1))
		defer clear(raw)
		if e != nil || len(raw) > catalogLimit {
			return 2
		}
		var a archive
		if json.Unmarshal(raw, &a) != nil || len(a.Profiles) != 1 || a.Profiles[0] == nil {
			return 2
		}
		delete(a.Profiles[0], "hvpnStoredOnly")
		a.Profiles[0]["autoConnect"] = false
		a.Settings = nil
		restored, e := fromArchive([]byte(compact(a)))
		if e != nil {
			return 2
		}
		result, err = json.Marshal(restored)
		if err != nil || len(result) > catalogLimit || validateTransfer(result) != nil {
			return 2
		}
	} else if request.Op == "open" || request.Op == "unpack" {
		raw, e := io.ReadAll(io.LimitReader(reader, int64(transferLimit+headerSize+29)))
		if e != nil {
			return 1
		}
		defer clear(raw)
		var plain []byte
		if request.Op == "unpack" {
			plain, e = unpackPlain(raw)
		} else {
			plain, e = decrypt(raw, request.Password)
		}
		if e != nil {
			return 1
		}
		catalog, e := readArchive(plain, request.StageDatabases)
		if e != nil {
			return 2
		}
		// Validate the full bindings before sharing their immutable material
		// with the library on the bounded private bridge to Vault.
		projection := maps.Clone(catalog)
		delete(projection, "library")
		full, e := json.Marshal(projection)
		if len(full) > catalogLimit {
			return 3
		}
		if e != nil || validateTransfer(full) != nil {
			return 2
		}
		compactBindings(catalog)
		result, err = json.Marshal(catalog)
		if len(result) > catalogLimit {
			return 3
		}
		if err != nil {
			return 2
		}
	} else if request.Op == "seal" || request.Op == "pack" {
		payload, e := io.ReadAll(io.LimitReader(reader, catalogLimit+1))
		if e != nil || len(payload) > catalogLimit {
			return 3
		}
		defer clear(payload)
		archive, e := toArchive(payload)
		if e != nil {
			return 2
		}
		defer clear(archive)
		if len(archive) > transferLimit {
			return 4
		}
		if request.Op == "pack" {
			result, err = packPlain(archive)
		} else {
			result, err = encrypt(archive, request.Password)
		}
	} else {
		return 1
	}
	if err != nil {
		return 1
	}
	defer clear(result)
	if _, err = output.Write(result); err != nil {
		return 1
	}
	return 0
}

func runTransfer() {
	if len(os.Args) == 2 && os.Args[1] == "transfer" {
		os.Exit(transfer(os.Stdin, os.Stdout))
	}
}
