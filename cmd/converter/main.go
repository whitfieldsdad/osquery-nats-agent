// Command converter converts query results between output formats. It reads records in any
// of the agent's output formats (JSON lines, pretty-printed JSON or a JSON array, optionally
// gzip-compressed) from a file or stdin, and writes them as JSON lines in another format to
// stdout or a file (gzip-compressed if its name ends in .gz).
//
// Usage:
//
//	converter -to osquery-event [-from auto] [-snapshot] [-o output.jsonl[.gz]] [input|-]
package main

import (
	"bufio"
	"compress/gzip"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/whitfieldsdad/osquery-nats-sidecar/internal"
)

func main() {
	formats := make([]string, len(internal.OutputFormats))
	for i, f := range internal.OutputFormats {
		formats[i] = string(f)
	}
	from := flag.String("from", string(internal.FormatAuto), "format of the input records: auto (detect each record's format), "+strings.Join(formats, ", "))
	to := flag.String("to", string(internal.FormatAgent), "format to convert to: "+strings.Join(formats, ", "))
	snapshot := flag.Bool("snapshot", false, "treat agent and raw input as snapshots (every row the query returned), as with the agent's snapshot setting; other formats record this themselves")
	output := flag.String("o", "-", `output file, or "-" for stdout; gzip-compressed if it ends in .gz`)
	flag.Usage = func() {
		fmt.Fprintf(flag.CommandLine.Output(), "usage: %s [flags] [input file, or - for stdin]\n", os.Args[0])
		flag.PrintDefaults()
	}
	flag.Parse()

	if flag.NArg() > 1 {
		flag.Usage()
		os.Exit(2)
	}
	input := flag.Arg(0)
	if input == "" {
		input = "-"
	}
	if err := run(input, *output, *from, *to, *snapshot); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run(input, output, from, to string, snapshot bool) (err error) {
	inFormat, err := internal.ParseInputFormat(from)
	if err != nil {
		return fmt.Errorf("-from: %w", err)
	}
	outFormat, err := internal.ParseOutputFormat(to)
	if err != nil {
		return fmt.Errorf("-to: %w", err)
	}

	in := io.Reader(os.Stdin)
	if input != "-" {
		f, err := os.Open(input)
		if err != nil {
			return err
		}
		defer f.Close()
		in = f
	}
	rr, err := internal.NewResultReader(in, inFormat)
	if err != nil {
		return fmt.Errorf("%s: %w", input, err)
	}
	rr.Snapshot = snapshot

	out, err := openOutput(output)
	if err != nil {
		return err
	}
	defer func() {
		if cerr := out.Close(); err == nil {
			err = cerr
		}
	}()

	enc := json.NewEncoder(out)
	enc.SetEscapeHTML(false)
	warnedRaw := false
	for n := 1; ; n++ {
		d, err := rr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return fmt.Errorf("%s: result %d: %w", input, n, err)
		}
		if d.Format == internal.FormatRaw && outFormat != internal.FormatRaw && !warnedRaw {
			warnedRaw = true
			fmt.Fprintln(os.Stderr, "warning: raw records carry no host, query, name or time; those fields will be empty")
		}
		for _, record := range internal.EncodeRecords(d.Result, outFormat, d.Snapshot) {
			if err := enc.Encode(record); err != nil {
				return fmt.Errorf("write %s: %w", output, err)
			}
		}
	}
}

// openOutput opens output ("-" for stdout) for writing, gzip-compressing it if its name
// ends in .gz.
func openOutput(output string) (io.WriteCloser, error) {
	if output == "-" {
		return &bufferedWriter{Writer: bufio.NewWriter(os.Stdout), closer: io.NopCloser(nil)}, nil
	}
	f, err := os.Create(output)
	if err != nil {
		return nil, err
	}
	if strings.HasSuffix(output, ".gz") {
		zw := gzip.NewWriter(f)
		return &bufferedWriter{Writer: bufio.NewWriter(zw), closer: multiCloser{zw, f}}, nil
	}
	return &bufferedWriter{Writer: bufio.NewWriter(f), closer: f}, nil
}

// bufferedWriter flushes its buffer before closing what is underneath it.
type bufferedWriter struct {
	*bufio.Writer
	closer io.Closer
}

func (w *bufferedWriter) Close() error {
	return errors.Join(w.Flush(), w.closer.Close())
}

// multiCloser closes each closer in turn.
type multiCloser []io.Closer

func (m multiCloser) Close() error {
	var errs []error
	for _, c := range m {
		errs = append(errs, c.Close())
	}
	return errors.Join(errs...)
}
