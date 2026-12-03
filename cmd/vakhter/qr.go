package main

import (
	"strings"

	"rsc.io/qr"
)

const (
	qrQuiet = 2             // modules of white border that a phone camera needs
	qrPaint = "\x1b[30;47m" // black on white, whatever the terminal's colors are
	qrReset = "\x1b[0m"
)

// terminalQR draws the text as a QR code of half-block characters, two rows
// of modules to each line. Each line sets its own black on white colors, so a
// light terminal does not invert the code.
func terminalQR(text string) (string, error) {
	code, err := qr.Encode(text, qr.L)
	if err != nil {
		return "", err
	}
	dark := func(x, y int) bool {
		x, y = x-qrQuiet, y-qrQuiet
		return x >= 0 && y >= 0 && x < code.Size && y < code.Size && code.Black(x, y)
	}
	size := code.Size + 2*qrQuiet
	var b strings.Builder
	for y := 0; y < size; y += 2 {
		b.WriteString(qrPaint)
		for x := 0; x < size; x++ {
			switch top, bottom := dark(x, y), dark(x, y+1); {
			case top && bottom:
				b.WriteString("█")
			case top:
				b.WriteString("▀")
			case bottom:
				b.WriteString("▄")
			default:
				b.WriteString(" ")
			}
		}
		b.WriteString(qrReset + "\n")
	}
	return b.String(), nil
}
