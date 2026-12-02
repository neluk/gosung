//go:build linux

package clock

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

const timesyncMessage = "7c8a41f37b764941a0e1780b1be2f037"
const timesyncUnit = "systemd-timesyncd.service"
const timesyncExecutable = "/usr/lib/systemd/systemd-timesyncd"

// Timesyncd uses the local system journal and the read-only kernel clock
// state. It requires a readable, current-boot timesyncd Initial Clock
// Synchronization record from the system unit. It sends no network traffic.
type Timesyncd struct{ Native }

func (Timesyncd) Reference(ctx context.Context, boot string) (BootReference, error) {
	if !ValidBootID(boot) {
		return BootReference{}, ErrInvalidBootID
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/journalctl", "--system", "--boot="+strings.ReplaceAll(boot, "-", ""),
		"--no-pager", "--quiet", "--lines=1", "--output=json",
		"--output-fields=MESSAGE_ID,_SYSTEMD_UNIT,_TRANSPORT,_EXE,REALTIME_USEC,BOOTTIME_USEC",
		"MESSAGE_ID="+timesyncMessage, "_SYSTEMD_UNIT="+timesyncUnit, "_TRANSPORT=journal", "_EXE="+timesyncExecutable)
	cmd.Env = []string{"LC_ALL=C"}
	var output journalRecord
	cmd.Stdout = &output
	if err := cmd.Run(); err != nil {
		return BootReference{}, fmt.Errorf("read systemd-timesyncd synchronization: %w", err)
	}
	return parseTimesyncRecord(output.buffer.Bytes(), boot)
}

type journalRecord struct{ buffer bytes.Buffer }

func (r *journalRecord) Write(p []byte) (int, error) {
	if len(p) > 4096-r.buffer.Len() {
		return 0, errors.New("oversized synchronization record")
	}
	return r.buffer.Write(p)
}

func parseTimesyncRecord(data []byte, boot string) (BootReference, error) {
	var record struct {
		Boot      string `json:"_BOOT_ID"`
		Unit      string `json:"_SYSTEMD_UNIT"`
		Transport string `json:"_TRANSPORT"`
		Exe       string `json:"_EXE"`
		Message   string `json:"MESSAGE_ID"`
		Wall      string `json:"REALTIME_USEC"`
		Elapsed   string `json:"BOOTTIME_USEC"`
	}
	if err := json.Unmarshal(data, &record); err != nil {
		return BootReference{}, err
	}
	if !ValidBootID(boot) || record.Boot != strings.ReplaceAll(boot, "-", "") || record.Unit != timesyncUnit ||
		record.Transport != "journal" || record.Exe != timesyncExecutable || record.Message != timesyncMessage {
		return BootReference{}, errors.New("synchronization record provenance mismatch")
	}
	wall, wallErr := strconv.ParseInt(record.Wall, 10, 64)
	elapsed, elapsedErr := strconv.ParseInt(record.Elapsed, 10, 64)
	if wallErr != nil || elapsedErr != nil || wall <= 0 || elapsed <= 0 || elapsed > math.MaxInt64/int64(time.Microsecond) ||
		!ValidWall(time.UnixMicro(wall)) {
		return BootReference{}, errors.New("invalid synchronization record time")
	}
	return BootReference{BootID: boot, Wall: time.UnixMicro(wall).UTC(), Elapsed: time.Duration(elapsed) * time.Microsecond}, nil
}
