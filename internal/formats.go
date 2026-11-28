package internal

import (
	"encoding/json"
	"fmt"
	"strings"
)

// OutputFormat is how results are encoded in output files and on output subjects.
type OutputFormat string

const (
	// FormatAgent is the agent's own format: one QueryResult per query run.
	FormatAgent OutputFormat = "agent"
	// FormatOsqueryBatch is osqueryd's batch format: one record per query run, with the
	// changed rows under "diffResults" (or, with Config.Snapshot, every row under "snapshot").
	FormatOsqueryBatch OutputFormat = "osquery-batch"
	// FormatOsqueryEvent is osqueryd's event format: one record per row, with the row under
	// "columns" and "action" set to "added", "removed" or (with Config.Snapshot) "snapshot".
	FormatOsqueryEvent OutputFormat = "osquery-event"
	// FormatECS is one Elastic Common Schema document per row, with the row under
	// "osquery.result.columns", as in Filebeat's osquery module.
	FormatECS OutputFormat = "ecs"
	// FormatRaw is each row on its own, with nothing around it: one record per row returned
	// by the query (or, without Config.Snapshot, per row added since the previous run).
	// Without a frame there is nowhere to mark a row as removed or a run as failed, so
	// removed rows and errors are not delivered (errors are still logged).
	FormatRaw OutputFormat = "raw"
)

// OutputFormats are the valid output formats.
var OutputFormats = []OutputFormat{FormatRaw, FormatECS, FormatAgent, FormatOsqueryBatch, FormatOsqueryEvent}

// DefaultOutputFormat is the output format used when the config does not set one.
const DefaultOutputFormat = FormatRaw

// ECSVersion is the version of the Elastic Common Schema that ECS documents follow.
const ECSVersion = "8.17.0"

// osqueryCalendarTimeFormat is the format of osqueryd's "calendarTime" field.
const osqueryCalendarTimeFormat = "Mon Jan _2 15:04:05 2006 UTC"

// ParseOutputFormat returns the output format named s (case-insensitively), or
// DefaultOutputFormat if s is blank.
func ParseOutputFormat(s string) (OutputFormat, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return DefaultOutputFormat, nil
	}
	for _, f := range OutputFormats {
		if OutputFormat(s) == f {
			return f, nil
		}
	}
	names := make([]string, len(OutputFormats))
	for i, f := range OutputFormats {
		names[i] = string(f)
	}
	return "", fmt.Errorf("unknown output format %q (want one of: %s)", s, strings.Join(names, ", "))
}

// perRow reports whether format encodes each row as a record of its own.
func (f OutputFormat) perRow() bool {
	return f == FormatOsqueryEvent || f == FormatECS || f == FormatRaw
}

// EncodeRecords encodes result as the records of format: one record per query run, or
// one per row for the per-row formats (none, if a successful run has no rows to deliver).
// An unset format (as in an Agent built without LoadConfig) is FormatAgent.
// A failed run is one record in every format but FormatRaw, in which it is none, as are
// removed rows. snapshot reports whether result holds every
// row the query returned rather than the changes since its previous run.
func EncodeRecords(result QueryResult, format OutputFormat, snapshot bool) []any {
	switch format {
	case FormatOsqueryBatch:
		return []any{osqueryBatchRecord(result, snapshot)}
	case FormatRaw:
		if result.Error != nil {
			return nil
		}
		records := make([]any, len(result.Results))
		for i, row := range result.Results {
			records[i] = row
		}
		return records
	case FormatOsqueryEvent, FormatECS:
		encode := osqueryEventRecord
		if format == FormatECS {
			encode = ecsDocument
		}
		if result.Error != nil {
			return []any{encode(result, "error", nil)}
		}
		added := "added"
		if snapshot {
			added = "snapshot"
		}
		records := make([]any, 0, len(result.Results)+len(result.Removed))
		for _, row := range result.Results {
			records = append(records, encode(result, added, row))
		}
		for _, row := range result.Removed {
			records = append(records, encode(result, "removed", row))
		}
		return records
	default:
		return []any{result}
	}
}

// osqueryRecordBase returns the fields that osqueryd includes in every result record. The
// host's details are in "decorations". osqueryd's "epoch" and "counter" are left out, as
// the agent does not track them.
func osqueryRecordBase(result QueryResult) map[string]any {
	decorations := map[string]any{
		"host_uuid": result.Host.ID,
		"hostname":  result.Host.Hostname,
		"platform":  result.Host.Platform,
	}
	if result.Query != "" {
		decorations["query"] = result.Query
	}
	t := result.finished.UTC()
	return map[string]any{
		"name":           result.Name,
		"hostIdentifier": result.Host.Hostname,
		"calendarTime":   t.Format(osqueryCalendarTimeFormat),
		"unixTime":       t.Unix(),
		"numerics":       false,
		"decorations":    decorations,
	}
}

// osqueryBatchRecord encodes result in osqueryd's batch format, or its snapshot format if
// snapshot is set. A failed run has an "error" field (which osqueryd does not have) instead
// of rows.
func osqueryBatchRecord(result QueryResult, snapshot bool) map[string]any {
	record := osqueryRecordBase(result)
	switch {
	case result.Error != nil:
		record["error"] = *result.Error
	case snapshot:
		record["action"] = "snapshot"
		record["snapshot"] = nonNilRows(result.Results)
	default:
		record["diffResults"] = map[string]any{
			"added":   nonNilRows(result.Results),
			"removed": nonNilRows(result.Removed),
		}
	}
	return record
}

// osqueryEventRecord encodes one row of result in osqueryd's event format. A failed run is
// a record with action "error" and an "error" field (which osqueryd does not have) instead of
// columns.
func osqueryEventRecord(result QueryResult, action string, row map[string]any) any {
	record := osqueryRecordBase(result)
	record["action"] = action
	if result.Error != nil {
		record["error"] = *result.Error
	} else {
		record["columns"] = row
	}
	return record
}

// ecsDocument encodes one row of result as an Elastic Common Schema document. A failed run
// is a document with event.outcome "failure" and the error in error.message.
func ecsDocument(result QueryResult, action string, row map[string]any) any {
	t := result.finished.UTC()
	osqueryResult := map[string]any{
		"action":          action,
		"host_identifier": result.Host.Hostname,
		"calendar_time":   t.Format(osqueryCalendarTimeFormat),
		"unix_time":       t.Unix(),
		"query":           result.Query,
	}
	if result.Name != "" {
		osqueryResult["name"] = result.Name
	}
	event := map[string]any{
		"kind":    "state",
		"module":  "osquery",
		"dataset": "osquery.result",
		"action":  action,
		"type":    []string{"info"},
	}
	doc := map[string]any{
		"@timestamp": t.Format("2006-01-02T15:04:05.000Z"),
		"ecs":        map[string]any{"version": ECSVersion},
		"agent":      map[string]any{"type": "osquery-nats-agent"},
		"event":      event,
		"host":       ecsHost(result.Host),
		"osquery":    map[string]any{"result": osqueryResult},
	}
	if result.Error != nil {
		event["kind"], event["outcome"], event["type"] = "event", "failure", []string{"error"}
		doc["error"] = map[string]any{"message": *result.Error}
	} else {
		osqueryResult["columns"] = row
	}
	return doc
}

// ecsHost returns the ECS host fields for host.
func ecsHost(host Host) map[string]any {
	fields := map[string]any{}
	if host.ID != "" {
		fields["id"] = host.ID
	}
	if host.Hostname != "" {
		fields["name"] = host.Hostname
		fields["hostname"] = host.Hostname
	}
	var ips, macs []string
	seen := map[string]bool{}
	for _, iface := range host.NetworkInterfaces {
		for _, ip := range iface.IPAddresses {
			if !seen[ip] {
				seen[ip] = true
				ips = append(ips, ip)
			}
		}
		// ECS writes MAC addresses in upper case, with bytes separated by hyphens.
		if mac := strings.ToUpper(strings.ReplaceAll(iface.MACAddress, ":", "-")); mac != "" && !seen[mac] {
			seen[mac] = true
			macs = append(macs, mac)
		}
	}
	if len(ips) > 0 {
		fields["ip"] = ips
	}
	if len(macs) > 0 {
		fields["mac"] = macs
	}
	if host.Platform != "" {
		os := map[string]any{"platform": host.Platform, "type": host.Platform}
		if host.Platform == "darwin" {
			os["type"] = "macos"
		}
		fields["os"] = os
	}
	return fields
}

func nonNilRows(rows []map[string]any) []map[string]any {
	if rows == nil {
		return []map[string]any{}
	}
	return rows
}

// encodeForNATSAs encodes result in format as messages of at most limit bytes (see
// encodeForNATS). Each record of a per-row format is a message of its own; one too large
// to send is replaced by an error record naming paths, the files the full result was
// written to, or, in FormatRaw, which has no error records, left out. dropped is the
// number of rows dropped.
func encodeForNATSAs(result QueryResult, paths []string, limit int64, format OutputFormat, snapshot bool) (msgs [][]byte, dropped int, err error) {
	if !format.perRow() {
		return splitForNATS(result, paths, limit, func(r QueryResult) ([]byte, error) {
			return json.Marshal(EncodeRecords(r, format, snapshot)[0])
		})
	}
	for _, record := range EncodeRecords(result, format, snapshot) {
		data, err := json.Marshal(record)
		if err != nil {
			return nil, 0, err
		}
		if int64(len(data)) > limit && format == FormatRaw {
			dropped++
			continue
		}
		if int64(len(data)) > limit {
			failed := result
			failed.Results, failed.Removed = nil, nil
			failed.Error = ptr(tooLargeMessage(len(data), limit, paths))
			if data, err = json.Marshal(EncodeRecords(failed, format, snapshot)[0]); err != nil {
				return nil, 0, err
			}
			dropped++
		}
		msgs = append(msgs, data)
	}
	return msgs, dropped, nil
}

// tooLargeMessage is the error sent in place of a result (or row) of size bytes, larger than
// the NATS max payload of limit bytes, whose full result was written to paths.
func tooLargeMessage(size int, limit int64, paths []string) string {
	msg := fmt.Sprintf("result is %d bytes, larger than the NATS max payload of %d bytes", size, limit)
	if len(paths) > 0 {
		msg += "; full result written to " + strings.Join(paths, ", ") + " on the host"
	}
	return msg
}
