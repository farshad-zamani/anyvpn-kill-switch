// Package geo answers "which country and network is this address in" from a
// database built into the program. It works offline, so it also works while the
// Internet is blocked, and no address is ever sent anywhere to be looked up.
//
// Data: IP to Country Lite and IP to ASN Lite by DB-IP (https://db-ip.com),
// licensed under CC BY 4.0. Rebuild with: go run ./tools/geogen
package geo

import (
	"bytes"
	"compress/gzip"
	_ "embed"
	"encoding/binary"
	"net/netip"
	"slices"
	"sort"

	"anyvpn/internal/geo/geofmt"
	"anyvpn/internal/policy"
)

//go:embed geo.bin.gz
var embedded []byte

// DB is a loaded location database.
type DB struct{ d *geofmt.Database }

// Load unpacks the built-in database.
func Load() (*DB, error) {
	zr, err := gzip.NewReader(bytes.NewReader(embedded))
	if err != nil {
		return nil, err
	}
	d, err := geofmt.Read(zr)
	if err != nil {
		return nil, err
	}
	return &DB{d}, nil
}

// Date tells how old the data is, as "2006-01".
func (db *DB) Date() string { return db.d.Date }

// Known reports whether cc is a country code that appears in the data.
func (db *DB) Known(cc string) bool { return cc != "ZZ" && slices.Contains(db.d.Countries, cc) }

func find(t geofmt.Table, key uint64) (uint32, bool) {
	i := sort.Search(len(t.Starts), func(i int) bool { return t.Starts[i] > key }) - 1
	if i < 0 {
		return 0, false
	}
	return t.Values[i], true
}

// Locate returns the country and network of ip. Unknown parts are left empty.
func (db *DB) Locate(ip netip.Addr) policy.Location {
	var l policy.Location
	if db == nil || !ip.IsValid() {
		return l
	}
	ip = ip.Unmap()
	cc, as := db.d.CC4, db.d.AS4
	var key uint64
	if ip.Is4() {
		b := ip.As4()
		key = uint64(binary.BigEndian.Uint32(b[:]))
	} else {
		cc, as = db.d.CC6, db.d.AS6
		b := ip.As16()
		key = binary.BigEndian.Uint64(b[:8])
	}
	if i, ok := find(cc, key); ok && int(i) < len(db.d.Countries) && db.d.Countries[i] != "ZZ" {
		l.Country = db.d.Countries[i]
	}
	if a, ok := find(as, key); ok && a != 0 {
		l.ASN, l.Org = a, db.d.Orgs[a]
	}
	return l
}
