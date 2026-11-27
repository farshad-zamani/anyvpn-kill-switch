// Command geogen rebuilds internal/geo/geo.bin.gz from the free DB-IP Lite CSV
// files (CC BY 4.0, https://db-ip.com/db/lite.php).
//
//	go run ./tools/geogen -country dbip-country-lite-YYYY-MM.csv.gz -asn dbip-asn-lite-YYYY-MM.csv.gz -date YYYY-MM
package main

import (
	"compress/gzip"
	"encoding/binary"
	"encoding/csv"
	"errors"
	"flag"
	"io"
	"log"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"anyvpn/internal/geo/geofmt"
)

type span struct {
	start, end uint64
	value      uint32
}

func key(a netip.Addr) uint64 {
	if a.Is4() {
		b := a.As4()
		return uint64(binary.BigEndian.Uint32(b[:]))
	}
	b := a.As16()
	return binary.BigEndian.Uint64(b[:8])
}

func rows(path string, fields int, fn func(from, to netip.Addr, rest []string)) {
	f, err := os.Open(path)
	if err != nil {
		log.Fatal(err)
	}
	defer f.Close()
	var r io.Reader = f
	if strings.HasSuffix(path, ".gz") {
		zr, err := gzip.NewReader(f)
		if err != nil {
			log.Fatal(err)
		}
		r = zr
	}
	cr := csv.NewReader(r)
	cr.FieldsPerRecord = fields
	n := 0
	for {
		rec, err := cr.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			log.Fatalf("%s: %v", path, err)
		}
		from, e1 := netip.ParseAddr(rec[0])
		to, e2 := netip.ParseAddr(rec[1])
		if e1 != nil || e2 != nil || from.Is4() != to.Is4() {
			log.Fatalf("%s: bad range %q %q", path, rec[0], rec[1])
		}
		fn(from, to, rec[2:])
		n++
	}
	log.Printf("%s: %d rows", path, n)
}

// table turns spans into starts, filling holes with 0 and merging neighbours.
func table(s []span) geofmt.Table {
	slices.SortStableFunc(s, func(a, b span) int {
		switch {
		case a.start < b.start:
			return -1
		case a.start > b.start:
			return 1
		}
		return 0
	})
	var t geofmt.Table
	add := func(start uint64, v uint32) {
		n := len(t.Starts)
		if n > 0 && t.Starts[n-1] == start {
			t.Values[n-1] = v
			return
		}
		if n > 0 && t.Values[n-1] == v {
			return
		}
		t.Starts, t.Values = append(t.Starts, start), append(t.Values, v)
	}
	next := uint64(0)
	for i, x := range s {
		if i > 0 && x.start > next {
			add(next, 0)
		}
		add(x.start, x.value)
		next = x.end + 1
	}
	if len(s) > 0 && next != 0 {
		add(next, 0)
	}
	return t
}

func main() {
	country := flag.String("country", "", "DB-IP country lite CSV (.gz allowed)")
	asn := flag.String("asn", "", "DB-IP ASN lite CSV (.gz allowed)")
	date := flag.String("date", "", "data month, YYYY-MM")
	out := flag.String("out", "internal/geo/geo.bin.gz", "output file")
	flag.Parse()
	if *country == "" || *asn == "" || *date == "" {
		flag.Usage()
		os.Exit(2)
	}

	db := &geofmt.Database{Date: *date, Countries: []string{"ZZ"}, Orgs: map[uint32]string{}}
	index := map[string]uint32{"ZZ": 0}
	var cc4, cc6, as4, as6 []span

	rows(*country, 3, func(from, to netip.Addr, rest []string) {
		code := rest[0]
		i, ok := index[code]
		if !ok {
			i = uint32(len(db.Countries))
			index[code] = i
			db.Countries = append(db.Countries, code)
		}
		s := span{key(from), key(to), i}
		if from.Is4() {
			cc4 = append(cc4, s)
		} else {
			cc6 = append(cc6, s)
		}
	})
	rows(*asn, 4, func(from, to netip.Addr, rest []string) {
		n, err := strconv.ParseUint(rest[0], 10, 32)
		if err != nil {
			log.Fatalf("bad ASN %q", rest[0])
		}
		name := rest[1]
		if len(name) > 48 {
			name = name[:48]
			for !utf8.ValidString(name) {
				name = name[:len(name)-1]
			}
		}
		db.Orgs[uint32(n)] = name
		s := span{key(from), key(to), uint32(n)}
		if from.Is4() {
			as4 = append(as4, s)
		} else {
			as6 = append(as6, s)
		}
	})
	db.CC4, db.CC6, db.AS4, db.AS6 = table(cc4), table(cc6), table(as4), table(as6)

	f, err := os.Create(*out)
	if err != nil {
		log.Fatal(err)
	}
	zw, _ := gzip.NewWriterLevel(f, gzip.BestCompression)
	if err := geofmt.Write(zw, db); err != nil {
		log.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		log.Fatal(err)
	}
	if err := f.Close(); err != nil {
		log.Fatal(err)
	}
	st, _ := os.Stat(*out)
	log.Printf("wrote %s (%d bytes): %d countries, %d networks, ranges cc4=%d cc6=%d as4=%d as6=%d",
		*out, st.Size(), len(db.Countries), len(db.Orgs), len(db.CC4.Starts), len(db.CC6.Starts), len(db.AS4.Starts), len(db.AS6.Starts))
}
