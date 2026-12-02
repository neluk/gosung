//go:build linux && (!amd64 || !cgo)

package main

import "errors"

func configureWorkload(directory string) (managedWorkload, error) {
	if directory != "" {
		return nil, errors.New("native Chrome supervisor requires Linux AMD64 and CGO")
	}
	return nil, nil
}
