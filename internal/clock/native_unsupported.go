//go:build !linux || !cgo

package clock

import "errors"

// Native is unavailable without Linux and cgo. The observation interface is
// portable and supports deterministic sources independently of the host clocks.
type Native struct{}

func (Native) BootID() (string, error) {
	return "", errors.New("native Gosung clocks require Linux and cgo")
}

func (Native) Synchronized() (bool, error) {
	return false, errors.New("native Gosung clocks require Linux and cgo")
}

func (Native) Observe() (Observation, error) {
	return Observation{}, errors.New("native Gosung clocks require Linux and cgo")
}
