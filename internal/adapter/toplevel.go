package adapter

import (
	"fmt"

	"go.starlark.net/syntax"
)

// checkTopLevel refuses a script whose top level does more than define
// functions and name literals. The top level runs when the policy loads, and a
// policy is staged with no proof, so it must not run code that could use
// unbounded memory or time. A default value of a parameter runs at the
// definition, so it must be a literal too.
func checkTopLevel(f *syntax.File) error {
	bad := func(n syntax.Node, what string) error {
		start, _ := n.Span()
		return fmt.Errorf("%s:%d: the top level may hold only def and name = literal, not %s", start.Filename(), start.Line, what)
	}
	for _, st := range f.Stmts {
		switch st := st.(type) {
		case *syntax.DefStmt:
			for _, p := range st.Params {
				if b, ok := p.(*syntax.BinaryExpr); ok && !isLiteral(b.Y) {
					return bad(b.Y, "a parameter default that is not a literal")
				}
			}
		case *syntax.AssignStmt:
			if _, ok := st.LHS.(*syntax.Ident); !ok || st.Op != syntax.EQ || !isLiteral(st.RHS) {
				return bad(st, "an assignment of anything but a literal to a name")
			}
		case *syntax.LoadStmt:
			return bad(st, "a load()")
		default:
			return bad(st, "any other statement")
		}
	}
	return nil
}

// isLiteral says whether e is a string, number, True, False, None, or a list,
// tuple or dict of literals.
func isLiteral(e syntax.Expr) bool {
	switch e := e.(type) {
	case *syntax.Literal:
		return true
	case *syntax.Ident:
		return e.Name == "True" || e.Name == "False" || e.Name == "None"
	case *syntax.ParenExpr:
		return isLiteral(e.X)
	case *syntax.UnaryExpr:
		_, num := e.X.(*syntax.Literal)
		return num && (e.Op == syntax.MINUS || e.Op == syntax.PLUS)
	case *syntax.ListExpr:
		return allLiteral(e.List)
	case *syntax.TupleExpr:
		return allLiteral(e.List)
	case *syntax.DictExpr:
		for _, en := range e.List {
			d, ok := en.(*syntax.DictEntry)
			if !ok || !isLiteral(d.Key) || !isLiteral(d.Value) {
				return false
			}
		}
		return true
	}
	return false
}

func allLiteral(xs []syntax.Expr) bool {
	for _, x := range xs {
		if !isLiteral(x) {
			return false
		}
	}
	return true
}
