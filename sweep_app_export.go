package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"

	"illumio-traffic-tool-v2/illumio"
)

var sweepAppColumns = []string{"Application", "Direction", "Peer Application", "Observed As", "App Coverage", "Overlap Note", "Outbound Coverage", "Inbound Coverage"}

type sweepAppMatch uint8

const (
	sweepUnknownApp sweepAppMatch = iota
	sweepThisApp
	sweepOtherApp
)

// Missing or conflicting identities are not evidence of internal traffic.
// An href can distinguish label objects with the same display name; when
// only a name was returned it must identify a single discovered label.
func sweepDetailMatcher(app illumio.Label, unique bool) func(string) (sweepAppMatch, error) {
	var previous string
	var last sweepAppMatch
	return func(raw string) (sweepAppMatch, error) {
		if raw == previous && raw != "" {
			return last, nil
		}
		var labels []illumio.FlowLabel
		if err := json.Unmarshal([]byte(raw), &labels); err != nil {
			return sweepUnknownApp, fmt.Errorf("invalid traffic label JSON: %w", err)
		}
		match := sweepUnknownApp
		for _, l := range labels {
			if !strings.EqualFold(l.Key, "app") {
				continue
			}
			var candidate sweepAppMatch
			switch {
			case l.Href != "" && l.Href == app.Href:
				if l.Value == "" || l.Value == app.Value {
					candidate = sweepThisApp
				}
			case l.Href != "":
				candidate = sweepOtherApp
			case l.Value == app.Value && unique:
				candidate = sweepThisApp
			case l.Value != "" && l.Value != app.Value:
				candidate = sweepOtherApp
			}
			if candidate == sweepUnknownApp || (match != sweepUnknownApp && candidate != match) {
				match = sweepUnknownApp
				break
			}
			match = candidate
		}
		previous, last = raw, match
		return match, nil
	}
}

// Compose from the already finalized directional exports, one row at a time.
// Do not deduplicate on IP/port or sum traffic: PCE observations can repeat
// legitimately, and adaptive windows need not align across the directions.
func (a *sweepArtifacts) writeAppReport(index int, src, dst sweepDirectionRecord) (string, error) {
	return a.writeAppReportFrom(a.root, index, src, dst)
}

func (a *sweepArtifacts) writeAppReportFrom(inputs *os.Root, index int, src, dst sweepDirectionRecord) (string, error) {
	return a.mergeAppReport(inputs, index, src, dst, nil)
}

// Keep excluded internal observations separate from the canonical CSV: query
// windows can differ, so similar endpoints do not prove identical observations.
type sweepOverlapAudit struct {
	capture    bool
	suppressed [2]int64
	sinks      [2]sweepOverlapSink
}

type sweepOverlapSink struct {
	out     *sweepOutput
	w       *csv.Writer
	err     error
	written int64
}

func (sink *sweepOverlapSink) add(a *sweepArtifacts, header, row []string) {
	if sink.err != nil {
		return
	}
	if sink.out == nil {
		sink.out, sink.err = a.newOutput()
		if sink.err != nil {
			return
		}
		sink.w = csv.NewWriter(sink.out.f)
		sink.err = sink.w.Write(header)
	}
	if sink.err == nil {
		sink.err = sink.w.Write(row)
	}
	if sink.err == nil {
		sink.written++
	} else {
		sink.out.discard()
	}
}

func (sink *sweepOverlapSink) finish(file string, count int64) error {
	if sink.err != nil {
		return sink.err
	}
	if sink.out == nil || count != sink.written {
		return fmt.Errorf("overlap capture count mismatch")
	}
	sink.w.Flush()
	if err := sink.w.Error(); err != nil {
		return err
	}
	return sink.out.publish(file, false)
}

func (audit *sweepOverlapAudit) discard() {
	for _, sink := range audit.sinks {
		if sink.out != nil {
			sink.out.discard()
		}
	}
}

func (a *sweepArtifacts) mergeAppReport(inputs *os.Root, index int, src, dst sweepDirectionRecord, audit *sweepOverlapAudit) (string, error) {
	p, err := a.newOutput()
	if err != nil {
		return "", err
	}
	defer p.discard()
	name, err := a.renderAppReport(context.Background(), p.f, inputs, index, src, dst, audit)
	if err != nil || name == "" {
		return "", err
	}
	if err := p.publish(name, false); err != nil {
		return "", err
	}
	return name, nil
}

// Compare regenerated CSV bytes directly with the existing owner file. In
// particular, a truncated report ending on a row boundary is valid CSV but
// is not a valid replacement for the original traffic. No temporary output
// or full-file buffer is needed, even for unusually wide fields.
type sweepReportComparator struct{ saved *bufio.Reader }

func (c sweepReportComparator) Write(p []byte) (int, error) {
	for offset := 0; offset < len(p); {
		n := min(c.saved.Size(), len(p)-offset)
		got, err := c.saved.Peek(n)
		if err != nil {
			if err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			return offset, err
		}
		if !bytes.Equal(got, p[offset:offset+n]) {
			return offset, fmt.Errorf("report does not match its saved directional inputs")
		}
		_, _ = c.saved.Discard(n) // n bytes already buffered by Peek
		offset += n
	}
	return len(p), nil
}

func (a *sweepArtifacts) compareSavedAppReport(ctx context.Context, inputs *os.Root, file string, index int, src, dst sweepDirectionRecord) error {
	f, err := openSweepInput(inputs, file)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	check := sweepReportComparator{bufio.NewReaderSize(f, 128*1024)}
	name, err := a.renderAppReport(ctx, check, inputs, index, src, dst, nil)
	if err != nil {
		return fmt.Errorf("verify %s: %w", file, err)
	}
	if name != file {
		return fmt.Errorf("unexpected application report %s", file)
	}
	if _, err = check.saved.Peek(1); err != io.EOF {
		if err == nil {
			return fmt.Errorf("unexpected trailing data in %s", file)
		}
		return err
	}
	return verifyResumeInput(inputs, file, info)
}

func (a *sweepArtifacts) renderAppReport(ctx context.Context, out io.Writer, inputs *os.Root, index int, src, dst sweepDirectionRecord, audit *sweepOverlapAudit) (string, error) {
	if index < 0 || index >= len(a.apps) {
		return "", fmt.Errorf("invalid application index %d", index)
	}
	app := a.apps[index]
	directions := [2]sweepDirectionRecord{src, dst}
	inputName := func(rec sweepDirectionRecord) string {
		if a.detail {
			return rec.Detail
		}
		return rec.CSV
	}
	for _, rec := range directions {
		if inputName(rec) == "" && (rec.Status == "complete" || rec.Status == "partial") {
			return "", fmt.Errorf("missing published input for %s", rec.Direction)
		}
	}
	if inputName(src) == "" && inputName(dst) == "" {
		return "", nil
	}
	coverage := "complete"
	header, kind := sweepEdgeHeader, "dependencies"
	if a.detail {
		header, kind = a.detailHeader(), "traffic"
	}
	name := sweepAppStem(index, app.Value) + "-" + kind
	if src.Status != "complete" || dst.Status != "complete" {
		coverage = "partial"
		name += "_PARTIAL"
	}
	name += ".csv"
	w := csv.NewWriter(out)
	if err := w.Write(append(slices.Clone(sweepAppColumns), header...)); err != nil {
		return "", err
	}

	unique := a.byName[app.Value] == 1
	encodedName := safeCSVCell(app.Value)
	// Two raw names ("=Name" and "'=Name") can render as the same safe
	// spreadsheet cell. Only the detail format retains the raw label object.
	uniqueInSummary := unique
	if !a.detail && strings.HasPrefix(encodedName, "'") {
		for n := range a.byName {
			if n != app.Value && safeCSVCell(n) == encodedName {
				uniqueInSummary = false
				break
			}
		}
	}
	for side, rec := range directions {
		file := inputName(rec)
		if file == "" {
			continue // e.g., destination was never started
		}
		axis := [2]string{sweepSource, sweepDestination}[side]
		if rec.Direction != axis || rec.LabelHref != app.Href || rec.Application != app.Value {
			return "", fmt.Errorf("mismatched %s input for application %s", axis, app.Value)
		}
		// If both views are fully covered, outbound owns internal traffic.
		// If only one is complete, prefer it. Otherwise neither side can
		// stand in for the other; preserve and flag both partial views.
		skipInternal := (side == 1 && src.Status == "complete") ||
			(side == 0 && src.Status != "complete" && dst.Status == "complete")
		err := func() error {
			f, err := openSweepInput(inputs, file)
			if err != nil {
				return err
			}
			defer f.Close()
			r := csv.NewReader(f)
			r.ReuseRecord = true
			h, err := r.Read()
			if err != nil {
				return err
			}
			if !slices.Equal(h, header) {
				return fmt.Errorf("unexpected directional CSV header")
			}
			appCols := [2]int{slices.Index(header, "Source Application"), slices.Index(header, "Destination Application")}
			infoCols := [2]int{slices.Index(header, "Source Classification"), slices.Index(header, "Destination Classification")}
			if a.detail {
				appCols = [2]int{slices.Index(header, "Src app"), slices.Index(header, "Dst app")}
				infoCols = [2]int{slices.Index(header, "Source Labels JSON"), slices.Index(header, "Destination Labels JSON")}
			}
			matchers := [2]func(string) (sweepAppMatch, error){sweepDetailMatcher(app, unique), sweepDetailMatcher(app, unique)}
			fields := make([]string, len(sweepAppColumns)+len(header))
			fields[0], fields[3], fields[4] = encodedName, [2]string{"Source", "Destination"}[side], coverage
			for i, direction := range directions {
				fields[6+i] = direction.Status
				if fields[6+i] == "" {
					fields[6+i] = "not started"
				}
			}
			var counted int64
			rowsColumn := slices.Index(header, "PCE Result Rows")
			for {
				if err := ctx.Err(); err != nil {
					return err
				}
				row, err := r.Read()
				if err == io.EOF {
					if counted != rec.Rows {
						return fmt.Errorf("row count does not match the sweep manifest")
					}
					return nil
				}
				if err != nil {
					return err
				}
				count := int64(1)
				if !a.detail {
					count, err = strconv.ParseInt(row[rowsColumn], 10, 64)
					if err != nil || count < 1 {
						return fmt.Errorf("invalid PCE result row count")
					}
				}
				if count > rec.Rows-counted {
					return fmt.Errorf("row count exceeds sweep manifest")
				}
				counted += count
				if inputs != a.root {
					// Saved files may have been edited since the sweep. Escape
					// new formula-like values; already-safe cells are unchanged.
					sweepCells(row)
				}
				var matches [2]sweepAppMatch
				for i := range matches {
					info := row[infoCols[i]]
					if a.detail {
						matches[i], err = matchers[i](info)
						if err != nil {
							return err
						}
					} else if info == "Application label" && row[appCols[i]] != "" {
						if row[appCols[i]] != encodedName {
							matches[i] = sweepOtherApp
						} else if uniqueInSummary {
							matches[i] = sweepThisApp
						}
					}
				}
				direction, note := [2]string{"Outbound", "Inbound"}[side], ""
				if matches[0] == sweepThisApp && matches[1] == sweepThisApp {
					if skipInternal {
						if audit != nil {
							audit.suppressed[side] += count
							if audit.capture {
								audit.sinks[side].add(a, header, row)
							}
						}
						continue
					}
					direction = "Internal"
					if src.Status != "complete" && dst.Status != "complete" {
						note = "Neither direction has complete coverage; internal observations may overlap. Do not add both views."
					}
				} else if matches[side] != sweepThisApp || matches[1-side] != sweepOtherApp {
					note = "Application identity is missing, ambiguous or inconsistent; direction follows the query. Observations may overlap."
				}
				fields[1], fields[2], fields[5] = direction, row[appCols[1-side]], note
				if fields[2] == "" {
					fields[2] = "No application label returned"
				}
				// Original cells (including Peer Application) already underwent
				// spreadsheet-formula protection in the directional CSV writer.
				copy(fields[len(sweepAppColumns):], row)
				if err := w.Write(fields); err != nil {
					return err
				}
			}
		}()
		if err != nil {
			return "", fmt.Errorf("merge %s: %w", file, err)
		}
	}
	w.Flush()
	if err := w.Error(); err != nil {
		return "", err
	}
	return name, nil
}
