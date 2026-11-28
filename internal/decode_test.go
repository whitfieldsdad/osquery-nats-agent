package internal

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"strings"
	"testing"
)

// encodeJSONL encodes records as JSON lines.
func encodeJSONL(t *testing.T, records []any) []byte {
	t.Helper()
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	for _, r := range records {
		if err := enc.Encode(r); err != nil {
			t.Fatal(err)
		}
	}
	return buf.Bytes()
}

// readResults reads every result from data.
func readResults(t *testing.T, data []byte, format OutputFormat, snapshot bool) []DecodedResult {
	t.Helper()
	rr, err := NewResultReader(bytes.NewReader(data), format)
	if err != nil {
		t.Fatal(err)
	}
	rr.Snapshot = snapshot
	var out []DecodedResult
	for {
		d, err := rr.Next()
		if errors.Is(err, io.EOF) {
			return out
		}
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, d)
	}
}

// convert reads data and encodes every result in format to, as generic JSON values.
func convert(t *testing.T, data []byte, to OutputFormat, snapshot bool) []any {
	t.Helper()
	var records []any
	for _, d := range readResults(t, data, FormatAuto, snapshot) {
		records = append(records, EncodeRecords(d.Result, to, d.Snapshot)...)
	}
	return generic(t, records)
}

// generic round-trips v through JSON, so that values compare equal regardless of Go types.
func generic(t *testing.T, v any) []any {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var out []any
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func failedResult() QueryResult {
	r := testResult()
	r.Results, r.Removed, r.Error = nil, nil, ptr("no such table: nope")
	return r
}

// TestConvertBetweenFormats converts every format to every other and checks that the result
// is what encoding the original result in that format gives, except where the source
// format does not carry what the target needs.
func TestConvertBetweenFormats(t *testing.T) {
	framed := []OutputFormat{FormatAgent, FormatOsqueryBatch, FormatOsqueryEvent, FormatECS}
	for _, snapshot := range []bool{false, true} {
		for _, base := range []QueryResult{testResult(), failedResult()} {
			base.setFinished(base.finished) // as the agent does
			if snapshot {
				base.Removed = nil
			}
			for _, from := range framed {
				for _, to := range append(framed, FormatRaw) {
					want := base
					// The osquery formats carry no network interfaces, and ECS only the
					// addresses, not which interface they belong to.
					switch from {
					case FormatOsqueryBatch, FormatOsqueryEvent:
						want.Host.NetworkInterfaces = []NetworkInterface{}
					case FormatECS:
						want.Host.NetworkInterfaces = ecsInterfaces(roundTrip(t, ecsHost(base.Host)))
					}
					if want.Results == nil && want.Error == nil {
						want.Results = []map[string]any{}
					}

					data := encodeJSONL(t, EncodeRecords(base, from, snapshot))
					got := convert(t, data, to, snapshot)
					wantRecords := generic(t, EncodeRecords(want, to, snapshot))
					if !reflect.DeepEqual(got, wantRecords) {
						t.Errorf("snapshot=%v error=%v %s -> %s:\n got  %v\n want %v", snapshot, base.Error != nil, from, to, got, wantRecords)
					}
				}
			}
		}
	}
}

func TestReadMergesRowsOfOneRun(t *testing.T) {
	a, b := testResult(), testResult()
	b.Name = "other"
	var records []any
	for _, r := range []QueryResult{a, b} {
		records = append(records, EncodeRecords(r, FormatOsqueryEvent, false)...)
	}
	got := readResults(t, encodeJSONL(t, records), FormatAuto, false)
	if len(got) != 2 {
		t.Fatalf("got %d results, want 2: %+v", len(got), got)
	}
	for i, d := range got {
		if len(d.Result.Results) != 2 || len(d.Result.Removed) != 1 {
			t.Errorf("result %d: %d added, %d removed rows; want 2 and 1", i, len(d.Result.Results), len(d.Result.Removed))
		}
	}
	if got[0].Result.Name != "processes" || got[1].Result.Name != "other" {
		t.Errorf("names = %q, %q", got[0].Result.Name, got[1].Result.Name)
	}
}

func TestReadInputShapes(t *testing.T) {
	r := testResult()
	records := EncodeRecords(r, FormatECS, false)
	jsonl := encodeJSONL(t, records)

	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	zw.Write(jsonl)
	zw.Close()

	array, _ := json.Marshal(records)
	var pretty bytes.Buffer
	for _, rec := range records {
		data, _ := json.MarshalIndent(rec, "", "  ")
		pretty.Write(data)
		pretty.WriteString("\n")
	}

	for name, data := range map[string][]byte{
		"jsonl":  jsonl,
		"gzip":   gz.Bytes(),
		"array":  append([]byte("\n  "), array...),
		"pretty": pretty.Bytes(),
	} {
		got := readResults(t, data, FormatAuto, false)
		if len(got) != 1 || len(got[0].Result.Results) != 2 || len(got[0].Result.Removed) != 1 || got[0].Format != FormatECS {
			t.Errorf("%s: got %+v", name, got)
		}
	}
	if got := readResults(t, nil, FormatAuto, false); len(got) != 0 {
		t.Errorf("empty input: got %+v", got)
	}
	if got := readResults(t, []byte("[]"), FormatAuto, false); len(got) != 0 {
		t.Errorf("empty array: got %+v", got)
	}
}

func TestReadRaw(t *testing.T) {
	data := []byte(`{"pid":"1","big":12345678901234567890}` + "\n" + `{"pid":"2"}`)
	got := readResults(t, data, FormatAuto, true)
	if len(got) != 2 || got[0].Format != FormatRaw || !got[0].Snapshot {
		t.Fatalf("got %+v", got)
	}
	out, _ := json.Marshal(EncodeRecords(got[0].Result, FormatRaw, false)[0])
	if string(out) != `{"big":12345678901234567890,"pid":"1"}` {
		t.Errorf("raw row = %s, want it unchanged", out)
	}
}

func TestReadForcedFormat(t *testing.T) {
	// An agent result read as raw is a row of its own.
	data := encodeJSONL(t, EncodeRecords(testResult(), FormatAgent, false))
	got := readResults(t, data, FormatRaw, false)
	if len(got) != 1 || got[0].Format != FormatRaw || got[0].Result.Results[0]["host"] == nil {
		t.Errorf("got %+v", got)
	}
}

func TestReadErrors(t *testing.T) {
	for name, data := range map[string]string{
		"not json":   "{nope",
		"not object": `"text"`,
		"null":       "null",
		"bad action": `{"hostIdentifier":"h","action":"added","columns":"x"}`,
	} {
		rr, err := NewResultReader(strings.NewReader(data), FormatAuto)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := rr.Next(); err == nil || errors.Is(err, io.EOF) {
			t.Errorf("%s: err = %v, want a decode error", name, err)
		}
	}
}

func TestDetectFormat(t *testing.T) {
	r := testResult()
	for _, f := range OutputFormats {
		for _, snapshot := range []bool{false, true} {
			for _, base := range []QueryResult{r, failedResult()} {
				for _, rec := range EncodeRecords(base, f, snapshot) {
					if got := DetectFormat(roundTrip(t, rec)); got != f {
						t.Errorf("DetectFormat(%s record, snapshot=%v, error=%v) = %s", f, snapshot, base.Error != nil, got)
					}
				}
			}
		}
	}
}

func TestParseInputFormat(t *testing.T) {
	for in, want := range map[string]OutputFormat{"": FormatAuto, "AUTO": FormatAuto, "ecs": FormatECS} {
		if got, err := ParseInputFormat(in); err != nil || got != want {
			t.Errorf("ParseInputFormat(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	if _, err := ParseInputFormat("xml"); err == nil {
		t.Error("want an error for an unknown format")
	}
}
