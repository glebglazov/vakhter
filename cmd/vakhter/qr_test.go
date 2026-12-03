package main

import (
	"strings"
	"testing"

	"rsc.io/qr"
)

// The drawing must hold the same modules as the code, so that a phone reads it.
func TestTheTerminalCodeHoldsEveryModuleOfTheCode(t *testing.T) {
	const text = "https://mac.tail1234.ts.net:7843/enroll/Zm9vYmFy"
	drawn, err := terminalQR(text)
	if err != nil {
		t.Fatal(err)
	}
	code, _ := qr.Encode(text, qr.L)
	lines := strings.Split(strings.TrimSuffix(drawn, "\n"), "\n")
	if want := (code.Size + 2*qrQuiet + 1) / 2; len(lines) != want {
		t.Fatalf("%d lines, want %d", len(lines), want)
	}
	for row, line := range lines {
		cells := []rune(strings.TrimSuffix(strings.TrimPrefix(line, qrPaint), qrReset))
		if len(cells) != code.Size+2*qrQuiet {
			t.Fatalf("line %d: %d cells", row, len(cells))
		}
		for x, cell := range cells {
			top := cell == '█' || cell == '▀'
			bottom := cell == '█' || cell == '▄'
			for half, got := range []bool{top, bottom} {
				mx, my := x-qrQuiet, 2*row+half-qrQuiet
				want := mx >= 0 && my >= 0 && mx < code.Size && my < code.Size && code.Black(mx, my)
				if got != want {
					t.Fatalf("module %d,%d: drawn %v, code %v", mx, my, got, want)
				}
			}
		}
	}
}
