package clock

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"
)

const referenceBoot = "11111111-1111-4111-8111-111111111111"
const referenceJSON = `{"_BOOT_ID":"11111111111141118111111111111111","_SYSTEMD_UNIT":"systemd-timesyncd.service","_TRANSPORT":"journal","_EXE":"/usr/lib/systemd/systemd-timesyncd","MESSAGE_ID":"7c8a41f37b764941a0e1780b1be2f037","REALTIME_USEC":"1796167407773918","BOOTTIME_USEC":"36621859"}`

func TestTimesyncdReferenceProvenance(t *testing.T) {
	got, err := parseTimesyncRecord([]byte(referenceJSON), referenceBoot)
	if err != nil || got.BootID != referenceBoot || got.Elapsed != 36621859*time.Microsecond ||
		!got.Wall.Equal(time.UnixMicro(1796167407773918)) {
		t.Fatalf("reference = %+v, %v", got, err)
	}
	for _, change := range [][2]string{
		{"11111111111141118111111111111111", "22222222222242228222222222222222"},
		{"systemd-timesyncd.service", "user.service"},
		{"/usr/lib/systemd/systemd-timesyncd", "/usr/bin/logger"},
		{"\"journal\"", "\"syslog\""},
		{timesyncMessage, strings.Repeat("0", 32)},
		{"\"36621859\"", "\"9223372036854775807\""},
		{"\"36621859\"", "[\"1\",\"2\"]"},
		{"1796167407773918", "-42"},
	} {
		if _, err := parseTimesyncRecord([]byte(strings.Replace(referenceJSON, change[0], change[1], 1)), referenceBoot); err == nil {
			t.Errorf("accepted changed reference field %q", change[0])
		}
	}
}

func TestTimesyncdNativeReadOnlyProbe(t *testing.T) {
	if os.Getenv("GOSUNG_TEST_NATIVE_TIME_PROBE") != "1" {
		t.Skip("opt-in read-only observation of the installed system time provider")
	}
	source := Timesyncd{}
	boot, err := source.BootID()
	if err != nil {
		t.Fatal(err)
	}
	ref, err := source.Reference(context.Background(), boot)
	if err != nil {
		t.Fatal(err)
	}
	synchronized, err := source.Synchronized()
	if err != nil {
		t.Fatal(err)
	}
	sample, err := source.Observe()
	if err != nil {
		t.Fatal(err)
	}
	if sample.BootID != ref.BootID || sample.Midpoint() < ref.Elapsed {
		t.Fatal("native reference does not belong to the observed boot clock")
	}
	t.Logf("kernel synchronized=%v, journal projection difference=%s", synchronized,
		sample.Wall.Sub(ref.Wall.Add(sample.Midpoint()-ref.Elapsed)))
}
