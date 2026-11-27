// Command release creates the signing key and signs release files.
//
//	go run ./tools/release keygen -key <file>
//	go run ./tools/release sign -key <file> -version 1.2.0 -file AnyVPNKillSwitch.exe -out update.json
//
// The private key must stay with the maintainer and outside the repository.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"

	"anyvpn/internal/update"
)

func main() {
	log.SetFlags(0)
	if len(os.Args) < 2 {
		log.Fatal("usage: release keygen|sign [flags]")
	}
	fs := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	keyPath := fs.String("key", "", "private key file")
	version := fs.String("version", "", "version being released")
	file := fs.String("file", "", "program to sign")
	out := fs.String("out", update.ManifestName, "manifest to write")
	fs.Parse(os.Args[2:])
	if *keyPath == "" {
		log.Fatal("-key is required")
	}

	switch os.Args[1] {
	case "keygen":
		if _, err := os.Stat(*keyPath); err == nil {
			log.Fatalf("%s already exists; refusing to replace a signing key", *keyPath)
		}
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			log.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(*keyPath), 0o700); err != nil {
			log.Fatal(err)
		}
		if err := os.WriteFile(*keyPath, []byte(base64.StdEncoding.EncodeToString(priv.Seed())+"\n"), 0o600); err != nil {
			log.Fatal(err)
		}
		fmt.Println("private key written to", *keyPath)
		fmt.Println("public key (put it in internal/update/key.go):", base64.StdEncoding.EncodeToString(pub))
	case "sign":
		if *version == "" || *file == "" {
			log.Fatal("-version and -file are required")
		}
		b, err := os.ReadFile(*keyPath)
		if err != nil {
			log.Fatal(err)
		}
		seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
		if err != nil || len(seed) != ed25519.SeedSize {
			log.Fatal("not a signing key file")
		}
		priv := ed25519.NewKeyFromSeed(seed)
		m, err := update.Describe(*version, *file)
		if err != nil {
			log.Fatal(err)
		}
		m.Sign(priv)
		// A release signed with the wrong key would be refused by every user.
		if err := m.Verify(update.PublicKey()); err != nil {
			log.Fatal("this key does not match the public key built into the program")
		}
		j, err := json.MarshalIndent(m, "", "  ")
		if err != nil {
			log.Fatal(err)
		}
		if err := os.WriteFile(*out, append(j, '\n'), 0o644); err != nil {
			log.Fatal(err)
		}
		fmt.Printf("signed %s %s (%d bytes) -> %s\n", m.File, m.Version, m.Size, *out)
	default:
		log.Fatal("usage: release keygen|sign [flags]")
	}
}
