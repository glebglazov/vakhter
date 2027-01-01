package approval_test

import (
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/glebglazov/vakhter/internal/approval"
)

// The Swift app reads the same file, so both sides refuse the same sends.
func TestSendExamples(t *testing.T) {
	data, err := os.ReadFile("../../testdata/approval/sends.json")
	if err != nil {
		t.Fatal(err)
	}
	var all []struct {
		Name string
		Now  int64
		Send approval.Send
		Good bool
	}
	if err := json.Unmarshal(data, &all); err != nil || len(all) != 12 {
		t.Fatalf("%d examples: %v", len(all), err)
	}
	for _, e := range all {
		if err := e.Send.Check(time.Unix(e.Now, 0)); (err == nil) != e.Good {
			t.Errorf("%s: %v", e.Name, err)
		}
	}
}
