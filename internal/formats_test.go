package internal

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"
)

func testResult() QueryResult {
	return QueryResult{
		Host: Host{
			ID:       "uuid-1",
			Hostname: "lab-1",
			Platform: "darwin",
			NetworkInterfaces: []NetworkInterface{
				{Name: "en0", IPAddresses: []string{"10.0.0.2", "fe80::1"}, MACAddress: "10:7c:61:21:5c:e1"},
				{Name: "en1", IPAddresses: []string{"10.0.0.2"}, MACAddress: "10:7c:61:21:5c:e1"},
			},
		},
		Name:     "processes",
		Query:    "SELECT pid FROM processes;",
		Results:  []map[string]any{{"pid": "1"}, {"pid": "2"}},
		Removed:  []map[string]any{{"pid": "3"}},
		finished: time.Date(2026, 11, 27, 9, 5, 6, 0, time.UTC),
	}
}

// roundTrip encodes v as JSON and decodes it into a generic value.
func roundTrip(t *testing.T, v any) map[string]any {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestParseOutputFormat(t *testing.T) {
	for in, want := range map[string]OutputFormat{"": FormatRaw, " ECS ": FormatECS, "agent": FormatAgent, "osquery-batch": FormatOsqueryBatch} {
		if got, err := ParseOutputFormat(in); err != nil || got != want {
			t.Errorf("ParseOutputFormat(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	if _, err := ParseOutputFormat("json"); err == nil || !strings.Contains(err.Error(), "osquery-event") {
		t.Errorf("err = %v, want one listing the formats", err)
	}
}

func TestFormatAgent(t *testing.T) {
	r := testResult()
	got := EncodeRecords(r, FormatAgent, false)
	if len(got) != 1 || !reflect.DeepEqual(got[0], r) {
		t.Errorf("records = %+v, want the result itself", got)
	}
	if _, ok := roundTrip(t, r)["finished"]; ok {
		t.Error("finished is encoded")
	}
}

func TestFormatOsqueryBatch(t *testing.T) {
	recs := EncodeRecords(testResult(), FormatOsqueryBatch, false)
	if len(recs) != 1 {
		t.Fatalf("%d records, want 1", len(recs))
	}
	got := roundTrip(t, recs[0])
	want := map[string]any{
		"name":           "processes",
		"hostIdentifier": "lab-1",
		"calendarTime":   "Fri Nov 27 09:05:06 2026 UTC",
		"unixTime":       float64(1795770306),
		"numerics":       false,
		"decorations":    map[string]any{"host_uuid": "uuid-1", "hostname": "lab-1", "platform": "darwin", "query": "SELECT pid FROM processes;"},
		"diffResults": map[string]any{
			"added":   []any{map[string]any{"pid": "1"}, map[string]any{"pid": "2"}},
			"removed": []any{map[string]any{"pid": "3"}},
		},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("batch record =\n%v\nwant\n%v", got, want)
	}

	r := testResult()
	r.Removed = nil
	snap := roundTrip(t, EncodeRecords(r, FormatOsqueryBatch, true)[0])
	if snap["action"] != "snapshot" || len(snap["snapshot"].([]any)) != 2 || snap["diffResults"] != nil {
		t.Errorf("snapshot record = %v", snap)
	}
	r.Results = nil
	if snap := roundTrip(t, EncodeRecords(r, FormatOsqueryBatch, true)[0]); snap["snapshot"] == nil {
		t.Errorf("empty snapshot record = %v, want an empty snapshot list", snap)
	}
}

func TestFormatOsqueryEvent(t *testing.T) {
	recs := EncodeRecords(testResult(), FormatOsqueryEvent, false)
	var got []string
	for _, rec := range recs {
		m := roundTrip(t, rec)
		got = append(got, m["action"].(string)+":"+m["columns"].(map[string]any)["pid"].(string))
		if m["name"] != "processes" || m["hostIdentifier"] != "lab-1" {
			t.Errorf("record = %v, want the query's name and host", m)
		}
	}
	if want := []string{"added:1", "added:2", "removed:3"}; !reflect.DeepEqual(got, want) {
		t.Errorf("records = %q, want %q", got, want)
	}

	r := testResult()
	r.Removed = nil
	for _, rec := range EncodeRecords(r, FormatOsqueryEvent, true) {
		if a := roundTrip(t, rec)["action"]; a != "snapshot" {
			t.Errorf("snapshot action = %v", a)
		}
	}
	r.Results = nil
	if recs := EncodeRecords(r, FormatOsqueryEvent, true); len(recs) != 0 {
		t.Errorf("%d records for no rows, want none", len(recs))
	}
}

func TestFormatECS(t *testing.T) {
	recs := EncodeRecords(testResult(), FormatECS, false)
	if len(recs) != 3 {
		t.Fatalf("%d documents, want 3", len(recs))
	}
	got := roundTrip(t, recs[2])
	want := map[string]any{
		"@timestamp": "2026-11-27T09:05:06.000Z",
		"ecs":        map[string]any{"version": ECSVersion},
		"agent":      map[string]any{"type": "osquery-nats-agent"},
		"event": map[string]any{
			"kind": "state", "module": "osquery", "dataset": "osquery.result", "action": "removed", "type": []any{"info"},
		},
		"host": map[string]any{
			"id": "uuid-1", "name": "lab-1", "hostname": "lab-1",
			"ip":  []any{"10.0.0.2", "fe80::1"},
			"mac": []any{"10-7C-61-21-5C-E1"},
			"os":  map[string]any{"platform": "darwin", "type": "macos"},
		},
		"osquery": map[string]any{"result": map[string]any{
			"name": "processes", "action": "removed", "host_identifier": "lab-1",
			"calendar_time": "Fri Nov 27 09:05:06 2026 UTC", "unix_time": float64(1795770306),
			"query": "SELECT pid FROM processes;", "columns": map[string]any{"pid": "3"},
		}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("ECS document =\n%v\nwant\n%v", got, want)
	}
}

func TestFormatRaw(t *testing.T) {
	recs := EncodeRecords(testResult(), FormatRaw, false)
	var got []string
	for _, rec := range recs {
		data, err := json.Marshal(rec)
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, string(data))
	}
	// Only the rows themselves; the removed row (pid 3) is left out.
	if want := []string{`{"pid":"1"}`, `{"pid":"2"}`}; !reflect.DeepEqual(got, want) {
		t.Errorf("records = %q, want %q", got, want)
	}

	r := testResult()
	r.Results, r.Removed, r.Error = nil, nil, ptr("osqueryi crashed")
	if recs := EncodeRecords(r, FormatRaw, false); len(recs) != 0 {
		t.Errorf("%d records for a failed run, want none", len(recs))
	}

	// A row too large to send is left out, as there is no error record to send instead.
	r = testResult()
	r.Results, r.Removed = []map[string]any{{"pid": "1"}, {"blob": strings.Repeat("x", 2000)}}, nil
	msgs, dropped, err := encodeForNATSAs(r, nil, 1500, FormatRaw, false)
	if err != nil || len(msgs) != 1 || dropped != 1 || string(msgs[0]) != `{"pid":"1"}` {
		t.Errorf("got %q, %d dropped, %v; want just the small row, 1 dropped", msgs, dropped, err)
	}
}

func TestFormatErrors(t *testing.T) {
	r := testResult()
	r.Results, r.Removed, r.Error = nil, nil, ptr("osqueryi crashed")
	for _, format := range OutputFormats {
		if format == FormatRaw {
			continue // tested in TestFormatRaw
		}
		recs := EncodeRecords(r, format, false)
		if len(recs) != 1 {
			t.Errorf("%s: %d records for a failed run, want 1", format, len(recs))
			continue
		}
		m := roundTrip(t, recs[0])
		var msg any
		if format == FormatECS {
			msg = m["error"].(map[string]any)["message"]
			if m["event"].(map[string]any)["outcome"] != "failure" {
				t.Errorf("ecs: event = %v, want outcome failure", m["event"])
			}
		} else {
			msg = m["error"]
		}
		if msg != "osqueryi crashed" {
			t.Errorf("%s: error = %v in %v", format, msg, m)
		}
	}
}

func TestEncodeForNATSAs(t *testing.T) {
	r := testResult()
	// Per-row formats send each row as a message of its own.
	msgs, dropped, err := encodeForNATSAs(r, nil, 1<<20, FormatOsqueryEvent, false)
	if err != nil || len(msgs) != 3 || dropped != 0 {
		t.Fatalf("got %d messages, %d dropped, %v; want 3, 0, nil", len(msgs), dropped, err)
	}

	// A row too large to send is replaced by an error naming the output files.
	r.Results = []map[string]any{{"pid": "1"}, {"blob": strings.Repeat("x", 2000)}}
	r.Removed = nil
	msgs, dropped, err = encodeForNATSAs(r, []string{"a.jsonl.gz"}, 1500, FormatECS, false)
	if err != nil || len(msgs) != 2 || dropped != 1 {
		t.Fatalf("got %d messages, %d dropped, %v; want 2, 1, nil", len(msgs), dropped, err)
	}
	var doc map[string]any
	if err := json.Unmarshal(msgs[1], &doc); err != nil {
		t.Fatal(err)
	}
	if msg, _ := doc["error"].(map[string]any)["message"].(string); !strings.Contains(msg, "a.jsonl.gz") {
		t.Errorf("error message = %q, want it to name the output file", msg)
	}

	// The batch format is split like the default one.
	msgs, dropped, err = encodeForNATSAs(r, nil, 1500, FormatOsqueryBatch, false)
	if err != nil || len(msgs) != 2 || dropped != 1 {
		t.Fatalf("batch: got %d messages, %d dropped, %v; want 2, 1, nil", len(msgs), dropped, err)
	}
	for _, m := range msgs {
		if len(m) > 1500 || !strings.Contains(string(m), `"hostIdentifier"`) {
			t.Errorf("batch message %s: want an osquery batch record of at most 1500 bytes", m)
		}
	}
}
