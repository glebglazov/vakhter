package proxy

import (
	"bytes"
	"io"
)

// scrubReader replaces each copy of old in src with new while it streams. It
// holds back the end of what it has read when that end could be the start of
// old, so a copy that spans two reads is still found.
type scrubReader struct {
	src      io.Reader
	old, new []byte
	carry    []byte // read from src, not yet released
	out      []byte // scrubbed, ready for the caller
	err      error
}

func newScrubReader(src io.Reader, old, replacement string) *scrubReader {
	return &scrubReader{src: src, old: []byte(old), new: []byte(replacement)}
}

func (s *scrubReader) Read(p []byte) (int, error) {
	for len(s.out) == 0 && s.err == nil {
		buf := make([]byte, 32*1024)
		n, err := s.src.Read(buf)
		s.carry = append(s.carry, buf[:n]...)
		if err != nil {
			s.err = err
		}
		replaced := bytes.ReplaceAll(s.carry, s.old, s.new)
		if s.err != nil {
			s.out, s.carry = replaced, nil
			break
		}
		keep := partialSuffix(replaced, s.old)
		s.out = append(s.out, replaced[:len(replaced)-keep]...)
		s.carry = append([]byte(nil), replaced[len(replaced)-keep:]...)
	}
	if len(s.out) == 0 {
		return 0, s.err
	}
	n := copy(p, s.out)
	s.out = s.out[n:]
	return n, nil
}

// partialSuffix is the length of the longest end of b that is a proper start of old.
func partialSuffix(b, old []byte) int {
	for k := min(len(old)-1, len(b)); k > 0; k-- {
		if bytes.HasPrefix(old, b[len(b)-k:]) {
			return k
		}
	}
	return 0
}
