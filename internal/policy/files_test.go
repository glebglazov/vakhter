package policy

import "testing"

func TestFilesLoadBackAsTheSamePolicy(t *testing.T) {
	for _, c := range pairs(t) {
		t.Run(c.name, func(t *testing.T) {
			old, next := parse(t, c.old), parse(t, c.next)
			for _, p := range []Policy{old, next, Meet(old, next)} {
				files, err := Files(p)
				if err != nil {
					t.Fatal(err)
				}
				back, err := LoadFiles(files)
				if err != nil {
					t.Fatalf("%v\n%s", err, files["p.yaml"])
				}
				if !Equal(back, p) {
					t.Fatalf("got %+v\nwant %+v\n%s", back, p, files["p.yaml"])
				}
			}
		})
	}
}
