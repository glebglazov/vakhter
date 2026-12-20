package policy

import (
	"slices"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/glebglazov/vakhter/internal/textdiff"
)

// Text is p as the files that a person reads to approve a change: what Files
// writes, with the hosts of each tool sorted, and the SHA256 fingerprint of
// each SSH key as a comment at the end of its line. Each entity is in the file
// that it came from. A comment is the one thing that Text adds to Files, and
// it has one form, "# SHA256:…", so no other words come in through it.
func Text(p Policy) (map[string]string, error) {
	p.Tools = slices.Clone(p.Tools)
	for i := range p.Tools {
		p.Tools[i].Hosts = slices.Sorted(slices.Values(p.Tools[i].Hosts))
	}
	files, err := Files(p)
	if err != nil {
		return nil, err
	}
	out := make(map[string]string, len(files))
	for path, data := range files {
		out[path] = fingerprinted(string(data))
	}
	return out, nil
}

// Changes is the change from old to next as the lines of a unified diff of
// their Text. It is empty when Equal(old, next), also when an entity moved to
// another file, because a move changes no right.
func Changes(old, next Policy) ([]string, error) {
	if Equal(old, next) {
		return nil, nil
	}
	from, err := Text(old)
	if err != nil {
		return nil, err
	}
	to, err := Text(next)
	if err != nil {
		return nil, err
	}
	return textdiff.Unified(from, to), nil
}

// fingerprinted adds "  # SHA256:…" to each line whose value is an SSH public
// key: a public_key: of a secret, or a host key in the list of a host.
func fingerprinted(text string) string {
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		value := strings.TrimSpace(line)
		value = strings.TrimPrefix(value, "public_key: ")
		value = strings.TrimPrefix(value, "- ")
		if !strings.HasPrefix(value, "ssh-") && !strings.HasPrefix(value, "ecdsa-") && !strings.HasPrefix(value, "sk-") {
			continue
		}
		if key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(value)); err == nil {
			lines[i] = line + "  # " + ssh.FingerprintSHA256(key)
		}
	}
	return strings.Join(lines, "\n")
}
