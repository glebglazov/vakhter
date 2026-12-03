//go:build ignore

// genicons writes the icons of the web app into ../web: a white check mark on
// the page's blue. Run it from this folder: go run main.go
package main

import (
	"fmt"
	"image"
	"image/color"
	"image/png"
	"math"
	"os"
)

func main() {
	for _, size := range []int{180, 192, 512} {
		if err := write(size); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}
}

// dist is the distance from (x, y) to the segment a-b.
func dist(x, y, ax, ay, bx, by float64) float64 {
	dx, dy := bx-ax, by-ay
	t := math.Max(0, math.Min(1, ((x-ax)*dx+(y-ay)*dy)/(dx*dx+dy*dy)))
	return math.Hypot(x-(ax+t*dx), y-(ay+t*dy))
}

func write(size int) error {
	s := float64(size)
	blue, white := color.RGBA{0x0a, 0x60, 0xd6, 0xff}, color.RGBA{0xff, 0xff, 0xff, 0xff}
	img := image.NewRGBA(image.Rect(0, 0, size, size))
	for py := 0; py < size; py++ {
		for px := 0; px < size; px++ {
			x, y := float64(px)+0.5, float64(py)+0.5
			d := math.Min(
				dist(x, y, 0.27*s, 0.54*s, 0.43*s, 0.70*s),
				dist(x, y, 0.43*s, 0.70*s, 0.75*s, 0.32*s))
			cover := math.Max(0, math.Min(1, 0.5+(0.075*s-d))) // an edge one pixel wide
			c := blue
			c.R = uint8(float64(blue.R)*(1-cover) + float64(white.R)*cover)
			c.G = uint8(float64(blue.G)*(1-cover) + float64(white.G)*cover)
			c.B = uint8(float64(blue.B)*(1-cover) + float64(white.B)*cover)
			img.SetRGBA(px, py, c)
		}
	}
	f, err := os.Create(fmt.Sprintf("../web/icon-%d.png", size))
	if err != nil {
		return err
	}
	defer f.Close()
	return png.Encode(f, img)
}
