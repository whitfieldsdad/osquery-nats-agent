package internal

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

// FormatAuto, as the input format of a ResultReader, detects the format of each record.
const FormatAuto OutputFormat = "auto"

// ParseInputFormat returns the input format named s (case-insensitively): one of
// OutputFormats, or FormatAuto, which is also returned if s is blank.
func ParseInputFormat(s string) (OutputFormat, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" || OutputFormat(s) == FormatAuto {
		return FormatAuto, nil
	}
	return ParseOutputFormat(s)
}

// DecodedResult is a query result read back from records in one of the output formats.
type DecodedResult struct {
	Result QueryResult
	// Format is the format the result's records were in.
	Format OutputFormat
	// Snapshot reports whether Result holds every row the query returned rather than the
	// changes since its previous run. The osquery and ECS formats record this (as the
	// "snapshot" action); for the agent and raw formats it is ResultReader.Snapshot.
	Snapshot bool
}

// ResultReader reads query results from records written in any of the output formats:
// JSON values, one after another (JSON lines, as in the agent's output files, or
// pretty-printed), or the elements of a single JSON array, optionally gzip-compressed.
//
// The records of a per-row format (osquery-event, ecs) that come from the same query run
// (same host, query, name, time and snapshot-ness) and are next to each other are merged
// back into one result, so that converting them to a per-run format gives one record per
// run. Raw records carry nothing to tell runs apart, so each raw row is a result of its own,
// with no host, query or time.
type ResultReader struct {
	// Format is the format of the records, or FormatAuto to detect it record by record.
	Format OutputFormat
	// Snapshot is whether results in the agent and raw formats, which do not record it,
	// hold every row the query returned (see DecodedResult.Snapshot).
	Snapshot bool

	dec     *json.Decoder
	inArray bool
	started bool
	pending *DecodedResult
	key     string
}

// NewResultReader returns a reader of the records in r, which may be gzip-compressed.
func NewResultReader(r io.Reader, format OutputFormat) (*ResultReader, error) {
	br := bufio.NewReader(r)
	if magic, _ := br.Peek(2); bytes.Equal(magic, []byte{0x1f, 0x8b}) {
		zr, err := gzip.NewReader(br)
		if err != nil {
			return nil, fmt.Errorf("open gzip stream: %w", err)
		}
		r = zr
	} else {
		r = br
	}
	// Peek at the first non-blank byte to see whether the records are in a JSON array.
	br = bufio.NewReader(r)
	first, err := br.ReadByte()
	for err == nil && (first == ' ' || first == '\t' || first == '\r' || first == '\n') {
		first, err = br.ReadByte()
	}
	if err == nil {
		br.UnreadByte()
	} else if err != io.EOF {
		return nil, err
	}
	dec := json.NewDecoder(br)
	dec.UseNumber() // keep large integers in rows exact
	return &ResultReader{Format: format, dec: dec, inArray: first == '['}, nil
}

// Next returns the next result, or io.EOF once there are no more.
func (rr *ResultReader) Next() (DecodedResult, error) {
	cur := rr.pending
	rr.pending = nil
	if cur == nil {
		d, key, err := rr.readRecord()
		if err != nil {
			return DecodedResult{}, err
		}
		cur, rr.key = &d, key
	}
	if rr.key == "" {
		return *cur, nil
	}
	for {
		d, key, err := rr.readRecord()
		if err == io.EOF {
			return *cur, nil
		}
		if err != nil {
			return DecodedResult{}, err
		}
		if key != rr.key {
			rr.pending, rr.key = &d, key
			return *cur, nil
		}
		cur.Result.Results = append(cur.Result.Results, d.Result.Results...)
		cur.Result.Removed = append(cur.Result.Removed, d.Result.Removed...)
	}
}

// readRecord decodes the next record. key identifies the query run of a record that may be
// merged with others of the same run, and is "" for any other record.
func (rr *ResultReader) readRecord() (d DecodedResult, key string, err error) {
	if !rr.started {
		rr.started = true
		if rr.inArray {
			if _, err := rr.dec.Token(); err != nil { // the opening '['
				return d, "", fmt.Errorf("decode records: %w", err)
			}
		}
	}
	if rr.inArray && !rr.dec.More() {
		if _, err := rr.dec.Token(); err != nil { // the closing ']'
			return d, "", fmt.Errorf("decode records: %w", err)
		}
		rr.inArray = false
	}
	var m map[string]any
	if err := rr.dec.Decode(&m); err != nil {
		if err == io.EOF {
			return d, "", io.EOF
		}
		return d, "", fmt.Errorf("decode record: %w", err)
	}
	if m == nil {
		return d, "", errors.New("decode record: want a JSON object, got null")
	}
	return decodeRecord(m, rr.Format, rr.Snapshot)
}

// DetectFormat returns the output format that record m is in. Anything not recognisably in
// another format is FormatRaw.
func DetectFormat(m map[string]any) OutputFormat {
	if _, ok := m["@timestamp"]; ok {
		if _, ok := path(m, "osquery", "result").(map[string]any); ok {
			return FormatECS
		}
	}
	if _, ok := m["hostIdentifier"]; ok {
		if _, ok := m["columns"]; ok {
			return FormatOsqueryEvent
		}
		switch m["action"] {
		case "added", "removed", "error":
			return FormatOsqueryEvent
		}
		return FormatOsqueryBatch
	}
	if _, ok := m["host"].(map[string]any); ok {
		if _, ok := m["results"]; ok {
			return FormatAgent
		}
	}
	return FormatRaw
}

// decodeRecord decodes record m, in format (or the format detected, for FormatAuto).
func decodeRecord(m map[string]any, format OutputFormat, snapshot bool) (d DecodedResult, key string, err error) {
	if format == FormatAuto || format == "" {
		format = DetectFormat(m)
	}
	d.Format = format
	switch format {
	case FormatAgent:
		d.Result, err = decodeAgent(m)
		d.Snapshot = snapshot
	case FormatRaw:
		d.Result = QueryResult{Results: []map[string]any{m}}
		d.Snapshot = snapshot
	case FormatOsqueryBatch:
		d.Result, d.Snapshot, err = decodeOsqueryBatch(m)
	case FormatOsqueryEvent:
		d.Result, d.Snapshot, err = decodeOsqueryEvent(m)
		key = runKey(d)
	case FormatECS:
		d.Result, d.Snapshot, err = decodeECS(m)
		key = runKey(d)
	default:
		err = fmt.Errorf("unknown format %q", format)
	}
	if err != nil {
		return d, "", fmt.Errorf("decode %s record: %w", format, err)
	}
	if d.Result.Error != nil {
		key = ""
	}
	if d.Result.Host.NetworkInterfaces == nil {
		d.Result.Host.NetworkInterfaces = []NetworkInterface{}
	}
	if d.Result.Results == nil && d.Result.Error == nil {
		d.Result.Results = []map[string]any{}
	}
	return d, key, nil
}

// runKey identifies the query run a per-row record came from.
func runKey(d DecodedResult) string {
	r := d.Result
	return strings.Join([]string{string(d.Format), r.Host.ID, r.Host.Hostname, r.Host.Platform,
		r.Name, r.Query, strconv.FormatInt(r.finished.UnixNano(), 10), strconv.FormatBool(d.Snapshot)}, "\x00")
}

func decodeAgent(m map[string]any) (QueryResult, error) {
	// Re-marshal and decode into the struct, which is simpler than picking fields by hand.
	data, err := json.Marshal(m)
	if err != nil {
		return QueryResult{}, err
	}
	var r QueryResult
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := dec.Decode(&r); err != nil {
		return QueryResult{}, err
	}
	if r.Time != "" {
		t, err := time.ParseInLocation(TimeFormat, r.Time, time.UTC)
		if err != nil {
			return QueryResult{}, fmt.Errorf(`"time": %w`, err)
		}
		r.setFinished(t)
	} else if r.Date != "" {
		t, err := time.ParseInLocation(DateFormat, r.Date, time.UTC)
		if err != nil {
			return QueryResult{}, fmt.Errorf(`"date": %w`, err)
		}
		r.setFinished(t)
	}
	return r, nil
}

// decodeOsqueryBase decodes the fields common to osqueryd's result records.
func decodeOsqueryBase(m map[string]any) (QueryResult, error) {
	var r QueryResult
	r.Name = str(m["name"])
	r.Host.Hostname = str(m["hostIdentifier"])
	if dec, ok := m["decorations"].(map[string]any); ok {
		r.Host.ID = str(dec["host_uuid"])
		if h := str(dec["hostname"]); h != "" {
			r.Host.Hostname = h
		}
		r.Host.Platform = str(dec["platform"])
		r.Query = str(dec["query"])
	}
	if ts, ok := m["unixTime"]; ok {
		secs, err := toInt64(ts)
		if err != nil {
			return r, fmt.Errorf(`"unixTime": %w`, err)
		}
		r.setFinished(time.Unix(secs, 0))
	} else if ct := str(m["calendarTime"]); ct != "" {
		t, err := time.Parse(osqueryCalendarTimeFormat, ct)
		if err != nil {
			return r, fmt.Errorf(`"calendarTime": %w`, err)
		}
		r.setFinished(t)
	}
	if e, ok := m["error"]; ok && e != nil {
		r.Error = ptr(str(e))
	}
	return r, nil
}

func decodeOsqueryBatch(m map[string]any) (QueryResult, bool, error) {
	r, err := decodeOsqueryBase(m)
	if err != nil || r.Error != nil {
		return r, false, err
	}
	if rows, ok := m["snapshot"]; ok {
		r.Results, err = toRows(rows)
		return r, true, err
	}
	diff, _ := m["diffResults"].(map[string]any)
	if r.Results, err = toRows(diff["added"]); err != nil {
		return r, false, fmt.Errorf(`"diffResults.added": %w`, err)
	}
	if r.Removed, err = toRows(diff["removed"]); err != nil {
		return r, false, fmt.Errorf(`"diffResults.removed": %w`, err)
	}
	if len(r.Removed) == 0 {
		r.Removed = nil
	}
	return r, false, nil
}

func decodeOsqueryEvent(m map[string]any) (QueryResult, bool, error) {
	r, err := decodeOsqueryBase(m)
	if err != nil || r.Error != nil {
		return r, false, err
	}
	return withRow(r, str(m["action"]), m["columns"])
}

func decodeECS(m map[string]any) (QueryResult, bool, error) {
	var r QueryResult
	res, _ := path(m, "osquery", "result").(map[string]any)
	r.Name = str(res["name"])
	r.Query = str(res["query"])
	host, _ := m["host"].(map[string]any)
	r.Host.ID = str(host["id"])
	r.Host.Hostname = str(host["hostname"])
	if r.Host.Hostname == "" {
		r.Host.Hostname = str(host["name"])
	}
	if r.Host.Hostname == "" {
		r.Host.Hostname = str(res["host_identifier"])
	}
	r.Host.Platform = str(path(host, "os", "platform"))
	r.Host.NetworkInterfaces = ecsInterfaces(host)

	if ts := str(m["@timestamp"]); ts != "" {
		t, err := time.Parse(time.RFC3339Nano, ts)
		if err != nil {
			return r, false, fmt.Errorf(`"@timestamp": %w`, err)
		}
		r.setFinished(t)
	}
	if msg, ok := path(m, "error", "message").(string); ok || str(path(m, "event", "outcome")) == "failure" {
		r.Error = &msg
		return r, false, nil
	}
	action := str(res["action"])
	if action == "" {
		action = str(path(m, "event", "action"))
	}
	return withRow(r, action, res["columns"])
}

// ecsInterfaces rebuilds network interfaces from ECS's host.ip and host.mac. ECS does not
// say which address belongs to which interface, so the IP addresses are given as one
// unnamed interface and each MAC address as another: encoding them as ECS again gives the
// same host.ip and host.mac.
func ecsInterfaces(host map[string]any) []NetworkInterface {
	var ifaces []NetworkInterface
	if ips := strs(host["ip"]); len(ips) > 0 {
		ifaces = append(ifaces, NetworkInterface{IPAddresses: ips})
	}
	for _, mac := range strs(host["mac"]) {
		ifaces = append(ifaces, NetworkInterface{
			IPAddresses: []string{},
			MACAddress:  strings.ToLower(strings.ReplaceAll(mac, "-", ":")),
		})
	}
	return ifaces
}

// withRow adds row to r as a row of the given action ("added", "removed" or "snapshot"),
// reporting whether it is a snapshot row.
func withRow(r QueryResult, action string, columns any) (QueryResult, bool, error) {
	row, ok := columns.(map[string]any)
	if !ok {
		return r, false, fmt.Errorf(`"columns": want an object, got %T`, columns)
	}
	switch action {
	case "added", "snapshot", "":
		r.Results = []map[string]any{row}
	case "removed":
		r.Removed = []map[string]any{row}
	default:
		return r, false, fmt.Errorf("unknown action %q", action)
	}
	return r, action == "snapshot", nil
}

// setFinished sets when r's query finished, and the Date and Time formatted from it.
func (r *QueryResult) setFinished(t time.Time) {
	r.finished = t.UTC()
	r.Date = r.finished.Format(DateFormat)
	r.Time = r.finished.Format(TimeFormat)
}

// path returns the value at the given keys of nested objects in m, or nil.
func path(m map[string]any, keys ...string) any {
	var v any = m
	for _, k := range keys {
		obj, ok := v.(map[string]any)
		if !ok {
			return nil
		}
		v = obj[k]
	}
	return v
}

func str(v any) string {
	switch v := v.(type) {
	case string:
		return v
	case json.Number:
		return v.String()
	case nil:
		return ""
	default:
		return fmt.Sprint(v)
	}
}

func strs(v any) []string {
	switch v := v.(type) {
	case []any:
		out := make([]string, 0, len(v))
		for _, s := range v {
			out = append(out, str(s))
		}
		return out
	case string:
		return []string{v}
	}
	return nil
}

func toInt64(v any) (int64, error) {
	switch v := v.(type) {
	case json.Number:
		if n, err := v.Int64(); err == nil {
			return n, nil
		}
		f, err := v.Float64()
		return int64(f), err
	case string:
		return strconv.ParseInt(v, 10, 64)
	case float64:
		return int64(v), nil
	}
	return 0, fmt.Errorf("want a number, got %T", v)
}

func toRows(v any) ([]map[string]any, error) {
	if v == nil {
		return nil, nil
	}
	list, ok := v.([]any)
	if !ok {
		return nil, fmt.Errorf("want an array of rows, got %T", v)
	}
	rows := make([]map[string]any, 0, len(list))
	for i, item := range list {
		row, ok := item.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("row %d: want an object, got %T", i, item)
		}
		rows = append(rows, row)
	}
	return rows, nil
}
