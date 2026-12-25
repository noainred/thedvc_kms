//go:build race

package storage

import "testing"

func TestNoTransactionInsideAnother(t *testing.T) {
	s, _ := open(t)
	nothing := func(*Tx) error { return nil }
	for name, f := range map[string]func(func(*Tx) error) error{"read": s.View, "change": s.Update} {
		for inner, g := range map[string]func(func(*Tx) error) error{"read": s.View, "change": s.Update} {
			func() {
				defer func() {
					if recover() == nil {
						t.Errorf("a %s inside a %s went through", inner, name)
					}
				}()
				f(func(*Tx) error { return g(nothing) })
			}()
			if err := f(nothing); err != nil {
				t.Fatal(err)
			}
		}
	}
}
