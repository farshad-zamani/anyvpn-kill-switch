package autostart

import (
	"encoding/binary"
	"encoding/xml"
	"io"
	"strings"
	"testing"
	"unicode/utf16"
)

func TestTaskDefinition(t *testing.T) {
	exe := `C:\Program Files\Tom's & Co\AnyVPNKillSwitch.exe`
	b := File(exe)
	if b[0] != 0xFF || b[1] != 0xFE {
		t.Fatal("no byte order mark")
	}
	var u []uint16
	for i := 2; i+1 < len(b); i += 2 {
		u = append(u, binary.LittleEndian.Uint16(b[i:]))
	}
	text := string(utf16.Decode(u))

	d := xml.NewDecoder(strings.NewReader(text))
	d.CharsetReader = func(_ string, r io.Reader) (io.Reader, error) { return r, nil }
	var task struct {
		Command string `xml:"Actions>Exec>Command"`
		Args    string `xml:"Actions>Exec>Arguments"`
		Level   string `xml:"Principals>Principal>RunLevel"`
		Limit   string `xml:"Settings>ExecutionTimeLimit"`
		Battery string `xml:"Settings>DisallowStartIfOnBatteries"`
		OnLogon string `xml:"Triggers>LogonTrigger>Enabled"`
	}
	if err := d.Decode(&task); err != nil {
		t.Fatal(err)
	}
	if task.Command != exe || task.Args != Arguments || task.Level != "HighestAvailable" ||
		task.Limit != "PT0S" || task.Battery != "false" || task.OnLogon != "true" {
		t.Fatalf("%+v", task)
	}
	if !Starts(text, strings.ToUpper(exe)) || Starts(text, `C:\other.exe`) {
		t.Fatal("Starts")
	}
}
