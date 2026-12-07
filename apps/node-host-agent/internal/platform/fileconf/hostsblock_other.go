//go:build !unix

package fileconf

import "context"

func acquireHostsFlock(context.Context, string, string) (func(), error) {
	return func() {}, nil
}
