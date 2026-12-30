// Package skills holds the agent skills of vakhter. It is next to their
// folders because go:embed reads only below its own package, and because
// other skill installers look for skills/NAME/SKILL.md.
package skills

import _ "embed"

// Vakhter is the skill that teaches an agent to use vakhter.
//
//go:embed vakhter/SKILL.md
var Vakhter string
