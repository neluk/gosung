//go:build linux && amd64 && cgo

package main

import (
	"errors"
	"os"
	"path/filepath"

	"gosung/internal/selkies"
)

func configureWorkload(directory string) (managedWorkload, error) {
	if directory == "" {
		return nil, nil
	}
	if os.Geteuid() == 0 || !filepath.IsAbs(directory) || directory == "/" || filepath.Clean(directory) != directory {
		return nil, errors.New("native Chrome requires a non-root Gosung and a canonical supervisor socket directory")
	}
	return selkies.NativeClient{Directory: directory}, nil
}
