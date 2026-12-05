package policy

import "testing"

func TestTheSameFilesGiveTheSameHashAndAnyChangeGivesAnother(t *testing.T) {
	files := func(pairs ...string) map[string][]byte {
		m := map[string][]byte{}
		for i := 0; i < len(pairs); i += 2 {
			m[pairs[i]] = []byte(pairs[i+1])
		}
		return m
	}
	want := HashFiles(files("callers.yaml", "callers: {}\n", "tools/aws.yaml", "tools: {}\n"))
	if got := HashFiles(files("tools/aws.yaml", "tools: {}\n", "callers.yaml", "callers: {}\n")); got != want {
		t.Fatal("the order of the files changed the hash")
	}
	for name, other := range map[string]map[string][]byte{
		"one byte":            files("callers.yaml", "callers: {} \n", "tools/aws.yaml", "tools: {}\n"),
		"a file renamed":      files("callers.yaml", "callers: {}\n", "tools/aws2.yaml", "tools: {}\n"),
		"a byte moved":        files("callers.yaml", "callers: {}\n", "tools/aws.yaml", "tools: {}"),
		"a path into content": files("callers.yaml", "callers: {}\n", "tools/aws.yam", "ltools: {}\n"),
		"a file more":         files("callers.yaml", "callers: {}\n", "tools/aws.yaml", "tools: {}\n", "x.yaml", ""),
	} {
		if HashFiles(other) == want {
			t.Errorf("%s: the same hash", name)
		}
	}
	var back FilesHash
	if err := back.UnmarshalText([]byte(want.String())); err != nil || back != want {
		t.Fatalf("the hash does not read back from its text: %v", err)
	}
}
