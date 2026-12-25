//go:build !unix

package depot

import "errors"

func freeOn(string) (int64, error) { return 0, errors.New("not known on this system") }
