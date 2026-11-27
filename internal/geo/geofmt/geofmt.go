// Package geofmt is the compact on-disk form of the address location database.
//
// All integers are unsigned varints; range starts are stored as differences
// from the previous start, which compresses very well.
package geofmt

import (
	"bufio"
	"encoding/binary"
	"errors"
	"io"
)

const magic = "AVGEO001"

// Table maps address ranges to a value. Range i covers Starts[i] up to the next
// start. IPv4 keys are the address, IPv6 keys are its upper 64 bits.
type Table struct {
	Starts []uint64
	Values []uint32
}

// Database is the whole location database.
type Database struct {
	Date      string
	Countries []string          // two letter codes; CC tables hold indexes into this
	Orgs      map[uint32]string // network operator names by ASN
	CC4, CC6  Table
	AS4, AS6  Table
}

// Write serialises db.
func Write(w io.Writer, db *Database) error {
	bw := bufio.NewWriter(w)
	var tmp [binary.MaxVarintLen64]byte
	num := func(v uint64) { bw.Write(tmp[:binary.PutUvarint(tmp[:], v)]) }
	str := func(s string) { num(uint64(len(s))); bw.WriteString(s) }
	bw.WriteString(magic)
	str(db.Date)
	num(uint64(len(db.Countries)))
	for _, c := range db.Countries {
		str(c)
	}
	asns := make([]uint32, 0, len(db.Orgs))
	for a := range db.Orgs {
		asns = append(asns, a)
	}
	sortUint32(asns)
	num(uint64(len(asns)))
	prev := uint32(0)
	for _, a := range asns {
		num(uint64(a - prev))
		prev = a
		str(db.Orgs[a])
	}
	for _, t := range []*Table{&db.CC4, &db.CC6, &db.AS4, &db.AS6} {
		num(uint64(len(t.Starts)))
		last := uint64(0)
		for _, s := range t.Starts {
			num(s - last)
			last = s
		}
		for _, v := range t.Values {
			num(uint64(v))
		}
	}
	return bw.Flush()
}

// Read parses what Write produced.
func Read(r io.Reader) (*Database, error) {
	br := bufio.NewReaderSize(r, 64<<10)
	head := make([]byte, len(magic))
	if _, err := io.ReadFull(br, head); err != nil || string(head) != magic {
		return nil, errors.New("not a location database")
	}
	var failed error
	num := func() uint64 {
		v, err := binary.ReadUvarint(br)
		if err != nil && failed == nil {
			failed = err
		}
		return v
	}
	count := func() int {
		n := num()
		if n > 4<<20 {
			failed = errors.New("location database is damaged")
			return 0
		}
		return int(n)
	}
	str := func() string {
		b := make([]byte, min(count(), 255))
		if _, err := io.ReadFull(br, b); err != nil && failed == nil {
			failed = err
		}
		return string(b)
	}
	db := &Database{Date: str(), Orgs: map[uint32]string{}}
	for i, n := 0, count(); i < n && failed == nil; i++ {
		db.Countries = append(db.Countries, str())
	}
	asn := uint32(0)
	for i, n := 0, count(); i < n && failed == nil; i++ {
		asn += uint32(num())
		db.Orgs[asn] = str()
	}
	for _, t := range []*Table{&db.CC4, &db.CC6, &db.AS4, &db.AS6} {
		n := count()
		t.Starts, t.Values = make([]uint64, n), make([]uint32, n)
		last := uint64(0)
		for i := 0; i < n && failed == nil; i++ {
			last += num()
			t.Starts[i] = last
		}
		for i := 0; i < n && failed == nil; i++ {
			t.Values[i] = uint32(num())
		}
	}
	return db, failed
}
