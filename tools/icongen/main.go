// Command icongen draws the program's icons: a shield (protection) carrying the
// power switch sign (the kill switch) between waves (the Internet connection it
// guards), one colour for each state.
//
//	go run ./tools/icongen
//
// It writes cmd/anyvpn/app.ico (the program file and shortcuts), one icon per
// state beside it (window, task bar and tray) and docs/icon.png; for the web
// window of Linux and macOS one picture per state, and the icons of their
// packages in packaging/.
package main

import (
	"bytes"
	"encoding/binary"
	"image"
	"image/color"
	"image/png"
	"log"
	"math"
	"os"
	"path/filepath"
	"strings"
)

var sizes = []int{16, 20, 24, 32, 40, 48, 64, 128, 256}

type palette struct{ top, bottom, edge color.NRGBA }

func rgb(v uint32) color.NRGBA {
	return color.NRGBA{uint8(v >> 16), uint8(v >> 8), uint8(v), 255}
}

var states = []struct {
	file string
	p    palette
}{
	{"icon-off.ico", palette{rgb(0x9CA3AF), rgb(0x4B5563), rgb(0x374151)}},     // grey: not protecting
	{"icon-on.ico", palette{rgb(0x22C55E), rgb(0x15803D), rgb(0x14532D)}},      // green: protected
	{"icon-paused.ico", palette{rgb(0xFBBF24), rgb(0xC2760A), rgb(0x92400E)}},  // yellow: checking
	{"icon-blocked.ico", palette{rgb(0xF05252), rgb(0xB91C1C), rgb(0x7F1D1D)}}, // red: blocked
}

type point struct{ x, y float64 }

func cubic(out []point, a, b, c, d point) []point {
	const steps = 64
	for i := 1; i <= steps; i++ {
		t := float64(i) / steps
		u := 1 - t
		out = append(out, point{
			u*u*u*a.x + 3*u*u*t*b.x + 3*u*t*t*c.x + t*t*t*d.x,
			u*u*u*a.y + 3*u*u*t*b.y + 3*u*t*t*c.y + t*t*t*d.y,
		})
	}
	return out
}

// shield is the outline in a square of side 1.
func shield() []point {
	p := []point{{0.5, 0.02}}
	p = cubic(p, point{0.5, 0.02}, point{0.65, 0.11}, point{0.79, 0.14}, point{0.95, 0.14})
	p = append(p, point{0.95, 0.46})
	p = cubic(p, point{0.95, 0.46}, point{0.95, 0.72}, point{0.77, 0.89}, point{0.5, 0.99})
	p = cubic(p, point{0.5, 0.99}, point{0.23, 0.89}, point{0.05, 0.72}, point{0.05, 0.46})
	p = append(p, point{0.05, 0.14})
	return cubic(p, point{0.05, 0.14}, point{0.21, 0.14}, point{0.35, 0.11}, point{0.5, 0.02})
}

func inside(poly []point, x, y float64) bool {
	in := false
	for i, j := 0, len(poly)-1; i < len(poly); j, i = i, i+1 {
		a, b := poly[i], poly[j]
		if (a.y > y) != (b.y > y) && x < (b.x-a.x)*(y-a.y)/(b.y-a.y)+a.x {
			in = !in
		}
	}
	return in
}

// distance from the outline, used for the darker rim.
func edgeDistance(poly []point, x, y float64) float64 {
	best := math.Inf(1)
	for i, j := 0, len(poly)-1; i < len(poly); j, i = i, i+1 {
		a, b := poly[j], poly[i]
		dx, dy := b.x-a.x, b.y-a.y
		t := 0.0
		if l := dx*dx + dy*dy; l > 0 {
			t = math.Max(0, math.Min(1, ((x-a.x)*dx+(y-a.y)*dy)/l))
		}
		best = math.Min(best, math.Hypot(x-a.x-t*dx, y-a.y-t*dy))
	}
	return best
}

// power reports whether (x, y) is on the switch sign: an open ring and a bar,
// both with round ends.
func power(x, y, radius, width float64) bool {
	const cx, cy = 0.5, 0.52
	const gap = 40 * math.Pi / 180 // half opening at the top
	half := width / 2
	dx, dy := x-cx, y-cy
	if math.Abs(math.Hypot(dx, dy)-radius) <= half && math.Abs(math.Atan2(dx, -dy)) >= gap {
		return true
	}
	for _, s := range []float64{-1, 1} { // ring ends
		if math.Hypot(dx-s*radius*math.Sin(gap), dy+radius*math.Cos(gap)) <= half {
			return true
		}
	}
	top, bottom := cy-radius-width*0.35, cy-radius*0.18
	return math.Hypot(dx, y-math.Max(top, math.Min(bottom, y))) <= half
}

func mix(a, b color.NRGBA, t float64) color.NRGBA {
	t = math.Max(0, math.Min(1, t))
	f := func(x, y uint8) uint8 { return uint8(float64(x) + (float64(y)-float64(x))*t + 0.5) }
	return color.NRGBA{f(a.R, b.R), f(a.G, b.G), f(a.B, b.B), 255}
}

// look is the layout at one size, in a square of side 1.
type look struct {
	shield float64   // size of the shield
	waves  []float64 // radii of the wave arcs on both sides
	width  float64   // of a wave
	span   float64   // half angle of a wave, in degrees
}

// Small icons carry one heavy wave on each side, large ones two light ones.
func lookFor(size int) look {
	switch {
	case size <= 20:
		return look{0.76, []float64{0.468}, 0.064, 30}
	case size <= 24:
		return look{0.70, []float64{0.452}, 0.084, 33}
	case size <= 48:
		return look{0.63, []float64{0.395, 0.474}, 0.05, 36}
	}
	return look{0.62, []float64{0.40, 0.475}, 0.042, 37}
}

// wave reports on which arc (x, y) lies, or -1.
func wave(x, y float64, l look) int {
	dx, dy := math.Abs(x-0.5), math.Abs(y-0.5) // all four quadrants alike
	span := l.span * math.Pi / 180
	for i, r := range l.waves {
		if math.Atan2(dy, dx) <= span && math.Abs(math.Hypot(dx, dy)-r) <= l.width/2 {
			return i
		}
		if math.Hypot(dx-r*math.Cos(span), dy-r*math.Sin(span)) <= l.width/2 { // round ends
			return i
		}
	}
	return -1
}

func draw(size int, p palette) *image.NRGBA {
	const ss = 8 // samples per pixel and direction
	poly := shield()
	// small icons need heavier lines to stay readable
	radius, width := 0.22, 0.10
	if size <= 20 {
		radius, width = 0.245, 0.158
	} else if size <= 24 {
		radius, width = 0.235, 0.14
	} else if size <= 48 {
		radius, width = 0.228, 0.115
	}
	l := lookFor(size)
	rim := math.Max(1.0/float64(size), 0.02) / l.shield
	img := image.NewNRGBA(image.Rect(0, 0, size, size))
	for py := range size {
		for px := range size {
			var r, g, b, n float64 // colour weighted by coverage and opacity
			for sy := range ss {
				for sx := range ss {
					x := (float64(px) + (float64(sx)+0.5)/ss) / float64(size)
					y := (float64(py) + (float64(sy)+0.5)/ss) / float64(size)
					var c color.NRGBA
					alpha := 1.0
					// the shield is drawn in its own coordinates
					u, v := 0.5+(x-0.5)/l.shield, 0.5+(y-0.5)/l.shield
					if inside(poly, u, v) {
						c = mix(p.top, p.bottom, (v-0.1)/0.8)
						if edgeDistance(poly, u, v) < rim {
							c = mix(c, p.edge, 0.75)
						}
						if power(u, v, radius, width) {
							c = color.NRGBA{255, 255, 255, 255}
						}
					} else if i := wave(x, y, l); i >= 0 {
						c = mix(p.top, p.bottom, 0.45)
						if i > 0 {
							alpha = 0.7 // the signal fades outwards
						}
					} else {
						continue
					}
					r, g, b, n = r+alpha*float64(c.R), g+alpha*float64(c.G), b+alpha*float64(c.B), n+alpha
				}
			}
			if n > 0 {
				img.SetNRGBA(px, py, color.NRGBA{
					uint8(r/n + 0.5), uint8(g/n + 0.5), uint8(b/n + 0.5), uint8(255*n/(ss*ss) + 0.5)})
			}
		}
	}
	return img
}

// bitmap is the classic icon image format, understood by every part of Windows.
func bitmap(img *image.NRGBA) []byte {
	n := img.Bounds().Dx()
	var b bytes.Buffer
	le := func(v any) { binary.Write(&b, binary.LittleEndian, v) }
	le([]int32{40, int32(n), int32(2 * n)})
	le([]uint16{1, 32})
	le(make([]int32, 6))
	for y := n - 1; y >= 0; y-- {
		for x := range n {
			c := img.NRGBAAt(x, y)
			b.Write([]byte{c.B, c.G, c.R, c.A})
		}
	}
	stride := (n + 31) / 32 * 4
	for y := n - 1; y >= 0; y-- {
		row := make([]byte, stride)
		for x := range n {
			if img.NRGBAAt(x, y).A == 0 {
				row[x/8] |= 0x80 >> (x % 8)
			}
		}
		b.Write(row)
	}
	return b.Bytes()
}

func ico(p palette) ([]byte, error) {
	var images [][]byte
	for _, n := range sizes {
		img := draw(n, p)
		if n < 256 {
			images = append(images, bitmap(img))
			continue
		}
		var b bytes.Buffer
		if err := png.Encode(&b, img); err != nil {
			return nil, err
		}
		images = append(images, b.Bytes())
	}
	var out bytes.Buffer
	le := func(v any) { binary.Write(&out, binary.LittleEndian, v) }
	le([]uint16{0, 1, uint16(len(images))})
	offset := 6 + 16*len(images)
	for i, data := range images {
		n := byte(sizes[i] % 256)
		out.Write([]byte{n, n, 0, 0})
		le([]uint16{1, 32})
		le([]uint32{uint32(len(data)), uint32(offset)})
		offset += len(data)
	}
	for _, data := range images {
		out.Write(data)
	}
	return out.Bytes(), nil
}

func picture(size int, p palette) []byte {
	var b bytes.Buffer
	if err := png.Encode(&b, draw(size, p)); err != nil {
		log.Fatal(err)
	}
	return b.Bytes()
}

// icns is the macOS icon file: PNG pictures with a four letter kind each.
func icns(p palette) []byte {
	var body bytes.Buffer
	for _, e := range []struct {
		kind string
		size int
	}{{"icp4", 16}, {"icp5", 32}, {"ic07", 128}, {"ic08", 256}, {"ic09", 512}} {
		data := picture(e.size, p)
		body.WriteString(e.kind)
		binary.Write(&body, binary.BigEndian, uint32(len(data)+8))
		body.Write(data)
	}
	var out bytes.Buffer
	out.WriteString("icns")
	binary.Write(&out, binary.BigEndian, uint32(body.Len()+8))
	out.Write(body.Bytes())
	return out.Bytes()
}

func write(path string, data []byte) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		log.Fatal(err)
	}
	log.Println("wrote", path, len(data), "bytes")
}

func main() {
	log.SetFlags(0)
	dir := filepath.Join("cmd", "anyvpn")
	if _, err := os.Stat(dir); err != nil {
		log.Fatal("run from the repository folder: go run ./tools/icongen")
	}
	for _, s := range states {
		data, err := ico(s.p)
		if err != nil {
			log.Fatal(err)
		}
		write(filepath.Join(dir, s.file), data)
		state := strings.TrimSuffix(s.file, ".ico")
		write(filepath.Join("internal", "webui", "ui", state+".png"), picture(64, s.p))
		if s.file == "icon-on.ico" {
			write(filepath.Join(dir, "app.ico"), data)
			write(filepath.Join("docs", "icon.png"), picture(128, s.p))
			write(filepath.Join("packaging", "linux", "anyvpn.png"), picture(256, s.p))
			write(filepath.Join("packaging", "macos", "anyvpn.icns"), icns(s.p))
		}
	}
}
