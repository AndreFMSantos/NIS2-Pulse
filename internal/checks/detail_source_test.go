package checks

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
	"testing"
)

// isSentinel names the errors that are only compared with errors.Is, or are
// reported to the command line, and never become the detail of a finding.
var isSentinel = map[string]bool{
	`"the server does not offer STARTTLS"`: true,
}

func firstString(call *ast.CallExpr) string {
	if len(call.Args) > 0 {
		if lit, ok := call.Args[0].(*ast.BasicLit); ok {
			return lit.Value
		}
	}
	return ""
}

// A detail is written only through finding.Explain or finding.Unknown, which take
// a message with a text in every report language. Setting the Detail field by
// hand, or passing our own words as verbatim text, would leave the Portuguese
// report in English.
func TestDetailsAreTranslatableMessages(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	// Of the engine, only engine.go creates findings; the errors of target.go go
	// to the command line.
	for _, name := range append(files, "../engine/engine.go") {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		var problems []string
		report := func(n ast.Node, what string) {
			problems = append(problems, fset.Position(n.Pos()).String()+": "+what)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			switch v := n.(type) {
			case *ast.KeyValueExpr:
				if k, ok := v.Key.(*ast.Ident); ok && k.Name == "Detail" {
					report(v, "sets Detail by hand")
				}
			case *ast.AssignStmt:
				for _, l := range v.Lhs {
					if s, ok := l.(*ast.SelectorExpr); ok && s.Sel.Name == "Detail" {
						report(v, "assigns Detail by hand")
					}
				}
			case *ast.CallExpr:
				s, ok := v.Fun.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				pkg, _ := s.X.(*ast.Ident)
				switch {
				case s.Sel.Name == "Verbatim":
					report(v, "uses Verbatim; use a message, or message.FromError for an error")
				case pkg != nil && (pkg.Name == "errors" && s.Sel.Name == "New" || pkg.Name == "fmt" && s.Sel.Name == "Errorf"):
					if !isSentinel[firstString(v)] {
						report(v, "builds an error from free text; use the Err method of a message")
					}
				case s.Sel.Name == "With" || s.Sel.Name == "Err":
					for _, a := range v.Args {
						if lit, ok := a.(*ast.BasicLit); ok && lit.Kind == token.STRING && strings.Contains(lit.Value, " ") {
							report(v, "passes words as a value; they would stay in English")
						}
					}
				}
			}
			return true
		})
		for _, p := range problems {
			t.Error(p)
		}
	}
}
