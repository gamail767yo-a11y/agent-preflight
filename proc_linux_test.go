//go:build linux

package preflight

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const syntheticPort = 38761
const tableHeader = "sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n"

func ipFixture(bytes ...byte) string {
	var words strings.Builder
	for i := 0; i < len(bytes); i += 4 {
		fmt.Fprintf(&words, "%08X", binary.NativeEndian.Uint32(bytes[i:i+4]))
	}
	return words.String()
}

func tableRow(addr string, port int, state string, uid uint32, inode uint64) string {
	return fmt.Sprintf("0: %s:%04X 00000000:0000 %s 00000000:00000000 00:00000000 00000000 %d 0 %d 1\n",
		addr, port, state, uid, inode)
}

func testRows(t *testing.T, rows string, ipv6 bool) []socketRow {
	t.Helper()
	got, err := tcpRows(strings.NewReader(tableHeader+rows), syntheticPort, ipv6)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func TestTCPExactIPv4Listener(t *testing.T) {
	got := testRows(t, tableRow(ipFixture(127, 0, 0, 1), syntheticPort, "0A", 35, 8765), false)
	if len(got) != 1 || got[0] != (socketRow{inode: 8765, uid: 35}) {
		t.Fatalf("unexpected fixture result: %#v", got)
	}
}

func TestTCPIPv4WildcardCoversTheExactEndpoint(t *testing.T) {
	got := testRows(t, tableRow(ipFixture(0, 0, 0, 0), syntheticPort, "0A", 35, 11), false)
	if len(got) != 1 || got[0].possible {
		t.Fatalf("IPv4 wildcard was not usable: %#v", got)
	}
}

func TestTCPOtherLoopbackAddressDoesNotBindExactEndpoint(t *testing.T) {
	if got := testRows(t, tableRow(ipFixture(127, 0, 0, 2), syntheticPort, "0A", 35, 1), false); len(got) != 0 {
		t.Fatal("unrelated loopback address was selected")
	}
}

func TestTCPNonLoopbackAddressIsNotAResult(t *testing.T) {
	if got := testRows(t, tableRow(ipFixture(192, 0, 2, 1), syntheticPort, "0A", 35, 1), false); len(got) != 0 {
		t.Fatal("non-target IP was selected")
	}
}

func TestTCPWrongPortCannotProvideEvidence(t *testing.T) {
	if got := testRows(t, tableRow(ipFixture(127, 0, 0, 1), syntheticPort+1, "0A", 35, 1), false); len(got) != 0 {
		t.Fatal("adjacent port was selected")
	}
}

func TestTCPEstablishedAndTimeWaitRecordsAreNotListeners(t *testing.T) {
	addr := ipFixture(127, 0, 0, 1)
	if got := testRows(t, tableRow(addr, syntheticPort, "01", 35, 1)+tableRow(addr, syntheticPort, "06", 35, 0), false); len(got) != 0 {
		t.Fatal("a non-listening record was selected")
	}
}

func TestTCPIPv6WildcardIsPotentiallyDualStack(t *testing.T) {
	got := testRows(t, tableRow(strings.Repeat("0", 32), syntheticPort, "0A", 35, 33), true)
	if len(got) != 1 || !got[0].possible {
		t.Fatalf("potential IPv4 dual-stack ambiguity lost: %#v", got)
	}
}

func TestTCPNativeIPv6LoopbackDoesNotBindIPv4(t *testing.T) {
	v6 := make([]byte, 16)
	v6[15] = 1
	if got := testRows(t, tableRow(ipFixture(v6...), syntheticPort, "0A", 35, 33), true); len(got) != 0 {
		t.Fatal("::1 cannot prove an IPv4 listener")
	}
}

func TestTCPMappedIPv4IsNotAnUnqualifiedPositive(t *testing.T) {
	v6 := make([]byte, 16)
	copy(v6[10:], []byte{255, 255, 127, 0, 0, 1})
	got := testRows(t, tableRow(ipFixture(v6...), syntheticPort, "0A", 35, 33), true)
	if len(got) != 1 || !got[0].possible {
		t.Fatalf("mapped-IP capture lost: %#v", got)
	}
}

func TestTCPMappedOtherAddressDoesNotOverlapExactEndpoint(t *testing.T) {
	v6 := make([]byte, 16)
	copy(v6[10:], []byte{255, 255, 127, 0, 0, 2})
	if hits := testRows(t, tableRow(ipFixture(v6...), syntheticPort, "0A", 35, 33), true); len(hits) != 0 {
		t.Fatalf("mapped other IP misclassified: %#v", hits)
	}
}

func TestTCPMissingHeaderIsNotAnEmptyTrustedTable(t *testing.T) {
	if _, err := tcpRows(strings.NewReader("unavailable\n"), syntheticPort, false); err == nil {
		t.Fatal("invalid table accepted as queried")
	}
}

func TestTCPTruncatedRowCannotSupportConclusion(t *testing.T) {
	if _, err := tcpRows(strings.NewReader(tableHeader+"0: BAD\n"), syntheticPort, false); err == nil {
		t.Fatal("truncated kernel read accepted")
	}
}

func TestTCPMalformedTargetAddressIsNotIgnored(t *testing.T) {
	row := tableRow("NOTANIPX", syntheticPort, "0A", 35, 2)
	if _, err := tcpRows(strings.NewReader(tableHeader+row), syntheticPort, false); err == nil {
		t.Fatal("malformed IP accepted")
	}
}

func TestTCPMatchingInodeZeroIsUninterpretable(t *testing.T) {
	row := tableRow(ipFixture(127, 0, 0, 1), syntheticPort, "0A", 35, 0)
	if _, err := tcpRows(strings.NewReader(tableHeader+row), syntheticPort, false); err == nil {
		t.Fatal("zero inode accepted")
	}
}

func TestTCPOversizeRecordFailsClosed(t *testing.T) {
	giant := strings.Repeat("0", 4100)
	if _, err := tcpRows(strings.NewReader(tableHeader+giant), syntheticPort, false); err == nil {
		t.Fatal("oversize row accepted")
	}
}

func TestTCPMaximumRowCountIsEnforced(t *testing.T) {
	row := tableRow(ipFixture(127, 0, 0, 1), syntheticPort+1, "01", 35, 0)
	if _, err := tcpRows(strings.NewReader(tableHeader+strings.Repeat(row, maxTableRows+1)), syntheticPort, false); err == nil {
		t.Fatal("unbounded table accepted")
	}
}

func TestSocketNoListenerIsUnknownNotMatch(t *testing.T) {
	if _, reason := classifySocket(nil, 35); reason != "no_listener" {
		t.Fatal(reason)
	}
}

func TestSocketForeignOwnerIsUnresolved(t *testing.T) {
	if _, reason := classifySocket([]socketRow{{uid: 99, inode: 500}}, 35); reason != "listener_owner_unknown" {
		t.Fatal(reason)
	}
}

func TestSocketTwoInodesAmbiguousEvenIfSameUser(t *testing.T) {
	if _, reason := classifySocket([]socketRow{{uid: 35, inode: 499}, {uid: 35, inode: 500}}, 35); reason != "listener_ambiguous" {
		t.Fatal(reason)
	}
}

func TestSocketPossibleV6OverlapPreventsConfidentIPv4Result(t *testing.T) {
	if _, reason := classifySocket([]socketRow{{uid: 35, inode: 499}, {uid: 35, inode: 500, possible: true}}, 35); reason != "listener_scope_unknown" {
		t.Fatal(reason)
	}
}

func testProcStat(pid int, label string, state byte, ticks string) string {
	return fmt.Sprintf("%d (%s) %c %s%s 0\n", pid, label, state, strings.Repeat("0 ", 18), ticks)
}

func TestProcessStartTracksGenerationDespiteParensAndSpaces(t *testing.T) {
	n, ok := processStart(testProcStat(42, "spaces ) and (", 'S', "944"), 42)
	if !ok || n != 944 {
		t.Fatalf("unexpected identity: %d %v", n, ok)
	}
}

func TestProcessStartCannotBeReadFromAnotherPID(t *testing.T) {
	if _, ok := processStart(testProcStat(42, "fixture", 'S', "944"), 41); ok {
		t.Fatal("misidentified PID")
	}
}

func TestProcessStartRejectsZombieEvenWhenTicksAreIntact(t *testing.T) {
	if _, ok := processStart(testProcStat(42, "fixture", 'Z', "944"), 42); ok {
		t.Fatal("misidentified dead process")
	}
}

func TestProcessStartRejectsTruncatedOrNonnumericStat(t *testing.T) {
	for _, record := range []string{"42 (fixture) S 1 2", testProcStat(42, "fixture", 'S', "bad")} {
		if _, ok := processStart(record, 42); ok {
			t.Fatal("accepted invalid start time")
		}
	}
}

func fakePid(t *testing.T, root string, pid int, links []string, cwd string) {
	t.Helper()
	path := filepath.Join(root, fmt.Sprint(pid))
	if err := os.MkdirAll(filepath.Join(path, "fd"), 0700); err != nil {
		t.Fatal(err)
	}
	for i, link := range links {
		if err := os.Symlink(link, filepath.Join(path, "fd", fmt.Sprint(i))); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(path, "stat"), []byte(testProcStat(pid, "fixture", 'S', "141")), 0600); err != nil {
		t.Fatal(err)
	}
	if cwd != "" {
		if err := os.Symlink(cwd, filepath.Join(path, "cwd")); err != nil {
			t.Fatal(err)
		}
	}
}

func TestProcOwnerDoesNotReadOrTreatNonSocketFDLinksAsListeners(t *testing.T) {
	root := t.TempDir()
	fakePid(t, root, 101, []string{"/unrelated/file", "socket:[100]", "socket:[100]"}, root)
	fakePid(t, root, 102, []string{"pipe:[100]", "socket:[901]"}, root)
	pid, why := findOwner(root, socketRow{uid: uint32(os.Geteuid()), inode: 100})
	if pid != 101 || why != "" {
		t.Fatalf("unexpected fixture selection: %d %s", pid, why)
	}
}

func TestProcTwoProcessesHoldingSameSocketAreAmbiguous(t *testing.T) {
	root := t.TempDir()
	fakePid(t, root, 101, []string{"socket:[100]"}, root)
	fakePid(t, root, 102, []string{"socket:[100]"}, root)
	pid, why := findOwner(root, socketRow{uid: uint32(os.Geteuid()), inode: 100})
	if pid != 0 || why != "listener_ambiguous" {
		t.Fatalf("unexpected fixture selection: %d %s", pid, why)
	}
}

func TestProcAbsentOwnerIsNeverGuessedFromUIDAlone(t *testing.T) {
	root := t.TempDir()
	fakePid(t, root, 101, []string{"socket:[99]"}, root)
	pid, why := findOwner(root, socketRow{uid: uint32(os.Geteuid()), inode: 100})
	if pid != 0 || why != "listener_owner_unknown" {
		t.Fatalf("unexpected fixture selection: %d %s", pid, why)
	}
}

func TestProcInvalidOrDeletedCWDIsNotReturned(t *testing.T) {
	root := t.TempDir()
	fakePid(t, root, 101, nil, root+" (deleted)")
	result, why := observeOwner(root, socketRow{uid: uint32(os.Geteuid()), inode: 100}, 101)
	if result.cwd != "" || why != "listener_cwd_unknown" {
		t.Fatalf("fixture cwd unexpectedly disclosed")
	}
}

func TestProcValidOwnerFingerprintRetainsGenerationAndNotDescription(t *testing.T) {
	root := t.TempDir()
	fakePid(t, root, 101, nil, root)
	uid := uint32(os.Geteuid())
	result, why := observeOwner(root, socketRow{uid: uid, inode: 100}, 101)
	if why != "" || result != (listenerObservation{pid: 101, uid: uid, inode: 100, start: 141, cwd: root}) {
		t.Fatal("owner state was not proven")
	}
}

func TestTCPExplicitIPv6FindsOnlyExactNativeLoopbackAndWildcard(t *testing.T) {
	v6 := make([]byte, 16)
	v6[15] = 1
	body := tableHeader +
		tableRow(ipFixture(v6...), syntheticPort, "0A", 35, 100) +
		tableRow(strings.Repeat("0", 32), syntheticPort, "0A", 35, 200)
	got, err := tcpRowsFor(strings.NewReader(body), syntheticPort, true, true)
	if err != nil || len(got) != 2 || got[0].possible || got[1].possible {
		t.Fatalf("native IPv6 scope did not preserve exact/wildcard evidence: %v %v", got, err)
	}
}

func TestTCPExplicitNativeIPv6IgnoresV4MappedIPv6Sockets(t *testing.T) {
	v6 := make([]byte, 16)
	copy(v6[10:], []byte{255, 255, 127, 0, 0, 1})
	body := tableHeader + tableRow(ipFixture(v6...), syntheticPort, "0A", 35, 100)
	got, err := tcpRowsFor(strings.NewReader(body), syntheticPort, true, true)
	if err != nil || len(got) != 0 {
		t.Fatalf("mapped IPv4 must not be identified as native ::1: %v %v", got, err)
	}
}
