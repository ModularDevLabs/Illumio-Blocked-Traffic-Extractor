package main

import (
	"archive/zip"
	"compress/flate"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"illumio-traffic-tool-v2/illumio"
)

// A published zip is one atomic commit, not an invitation to salvage the
// last bytes of an anonymous staging file. Most zips contain one leaf. A
// verified RC8 direction can be imported as one multi-window batch because
// RC8 saved its dependency edges aggregated across those windows.
type sweepWindowMeta struct {
	Version                                  int
	RunID, Application, LabelHref, Direction string
	Start, End                               time.Time
	Detail                                   bool
	Keys                                     []string
	Complete, Capped                         []ExtractionWindow
	Rows, Ambiguous                          int64
}
type sweepWindowEdge struct {
	Edge  sweepEdge
	Count sweepCounts
}
type sweepLocalWindow struct {
	name  string
	info  os.FileInfo
	start time.Time
}
type sweepWindowStore struct {
	name    string
	files   *sweepArtifacts
	commits []sweepLocalWindow
}

func (w *sweepDirectionWriter) checkpointDir() string {
	return fmt.Sprintf(".checkpoints-%06d-%s", w.slot/2+1, w.record.Direction)
}

func (w *sweepDirectionWriter) newMeta(complete, capped []ExtractionWindow) sweepWindowMeta {
	id := ""
	if w.a.resume != nil {
		id = w.a.resume.RunID
	}
	return sweepWindowMeta{Version: 1, RunID: id, Application: w.record.Application, LabelHref: w.record.LabelHref, Direction: w.record.Direction, Start: w.a.start, End: w.a.end, Detail: w.a.detail, Keys: w.a.keys, Complete: complete, Capped: capped}
}

func (w *sweepDirectionWriter) windowStore() (*sweepWindowStore, error) {
	if w.checkpoints != nil {
		return w.checkpoints, nil
	}
	name := w.checkpointDir()
	if err := w.a.root.Mkdir(name, 0700); err != nil {
		return nil, err
	}
	dir, err := w.a.root.OpenRoot(name)
	if err != nil {
		return nil, err
	}
	w.checkpoints = &sweepWindowStore{name: name, files: &sweepArtifacts{root: dir, pending: map[*sweepOutput]bool{}, syncOutput: w.a.syncOutput}}
	return w.checkpoints, nil
}

func windowBounds(meta sweepWindowMeta) (time.Time, time.Time) {
	var start, end time.Time
	for _, group := range [][]ExtractionWindow{meta.Complete, meta.Capped} {
		for _, win := range group {
			if start.IsZero() || win.Start.Before(start) {
				start = win.Start
			}
			if win.EndExclusive.After(end) {
				end = win.EndExclusive
			}
		}
	}
	return start, end
}

func windowFile(meta sweepWindowMeta) string {
	start, end := windowBounds(meta)
	return fmt.Sprintf("leaf-%d-%d.zip", start.Unix(), end.Unix())
}

func mergeSweepCount(a, b sweepCounts) sweepCounts {
	a.Rows += b.Rows
	a.Flows += b.Flows
	if a.First.IsZero() || (!b.First.IsZero() && b.First.Before(a.First)) {
		a.First = b.First
	}
	if b.Last.After(a.Last) {
		a.Last = b.Last
	}
	return a
}

func (w *sweepDirectionWriter) commitCheckpoint(win ExtractionWindow, rows []illumio.TrafficFlow) error {
	meta := w.newMeta(nil, nil)
	if win.RetainedRows > 0 {
		if win.RetainedRows != len(rows) {
			return errors.New("capped sweep window does not match retained rows")
		}
		meta.Capped = []ExtractionWindow{win}
	} else {
		meta.Complete = []ExtractionWindow{win}
	}
	meta.Rows = int64(len(rows))
	edges := make(map[sweepEdge]sweepCounts)
	for _, f := range rows {
		k := w.edge(f)
		edges[k] = mergeSweepCount(edges[k], sweepCounts{Rows: 1, Flows: int64(f.NumConnections), First: f.FirstDetected, Last: f.LastDetected})
		if k.Ownership == "uncertain" {
			meta.Ambiguous++
		}
	}
	return w.saveCheckpoint(meta, edges, func(out *csv.Writer) error {
		writer := sweepDirectionWriter{a: w.a, csv: out}
		for _, f := range rows {
			if err := writer.detailRow(win, f); err != nil {
				return err
			}
		}
		return nil
	})
}

func checkpointZip(out io.Writer) *zip.Writer {
	z := zip.NewWriter(out)
	z.RegisterCompressor(zip.Deflate, func(w io.Writer) (io.WriteCloser, error) { return flate.NewWriter(w, flate.BestSpeed) })
	return z
}

func (w *sweepDirectionWriter) saveCheckpoint(meta sweepWindowMeta, edges map[sweepEdge]sweepCounts, detail func(*csv.Writer) error) error {
	store, err := w.windowStore()
	if err != nil {
		return err
	}
	p, err := store.files.newOutput()
	if err != nil {
		return err
	}
	defer p.discard()
	z := checkpointZip(p.f)
	m, err := z.Create("window.json")
	if err != nil {
		return err
	}
	if err = json.NewEncoder(m).Encode(meta); err != nil {
		return err
	}
	e, err := z.Create("edges.jsonl")
	if err != nil {
		return err
	}
	enc := json.NewEncoder(e)
	for k, v := range edges {
		if err = enc.Encode(sweepWindowEdge{k, v}); err != nil {
			return err
		}
	}
	if meta.Detail {
		d, err := z.Create("traffic.csv")
		if err != nil {
			return err
		}
		c := csv.NewWriter(d)
		if err = detail(c); err != nil {
			return err
		}
		c.Flush()
		if err = c.Error(); err != nil {
			return err
		}
	}
	if err = z.Close(); err != nil {
		return err
	}
	return w.adoptCheckpoint(p, meta, edges)
}

func (w *sweepDirectionWriter) adoptCheckpoint(p *sweepOutput, meta sweepWindowMeta, edges map[sweepEdge]sweepCounts) error {
	store := w.checkpoints
	name := windowFile(meta)
	if err := p.publish(name, false); err != nil {
		return err
	}
	info, err := store.files.root.Lstat(name)
	if err != nil {
		return err
	}
	// File contents were synced before atomic publication. Persist the
	// directory entry, too, where directory fsync is supported.
	if runtime.GOOS == "windows" {
		// Directory flushes aren't available here; flush the published name,
		// just as we do when handing off final reports on Windows.
		f, err := store.files.root.OpenFile(name, os.O_RDWR, 0)
		if err != nil {
			return err
		}
		if err = errors.Join(f.Sync(), f.Close()); err != nil {
			return err
		}
	} else {
		for _, dir := range []*os.Root{store.files.root, w.a.root} {
			f, err := dir.Open(".")
			if err != nil {
				return err
			}
			if err = errors.Join(f.Sync(), f.Close()); err != nil {
				return err
			}
		}
	}
	first, _ := windowBounds(meta)
	w.recordCheckpoint(sweepLocalWindow{name, info, first}, meta, edges)
	return nil
}

func (w *sweepDirectionWriter) recordCheckpoint(file sweepLocalWindow, meta sweepWindowMeta, edges map[sweepEdge]sweepCounts) {
	w.checkpoints.commits = append(w.checkpoints.commits, file)
	w.complete = append(w.complete, meta.Complete...)
	w.capped = append(w.capped, meta.Capped...)
	for k, v := range edges {
		w.edges[k] = mergeSweepCount(w.edges[k], v)
	}
	w.record.Rows += meta.Rows
	w.record.Ambiguous += meta.Ambiguous
}

func readWindowZip(root *os.Root, name string) (*os.File, map[string]*zip.File, error) {
	f, err := openSweepInput(root, name)
	if err != nil {
		return nil, nil, err
	}
	fail := func(e error) (*os.File, map[string]*zip.File, error) { f.Close(); return nil, nil, e }
	info, err := f.Stat()
	if err != nil {
		return fail(err)
	}
	z, err := zip.NewReader(f, info.Size())
	if err != nil {
		return fail(err)
	}
	entries := map[string]*zip.File{}
	for _, item := range z.File {
		if (item.Name != "window.json" && item.Name != "edges.jsonl" && item.Name != "traffic.csv") || entries[item.Name] != nil {
			return fail(errors.New("unexpected checkpoint entries"))
		}
		entries[item.Name] = item
	}
	if entries["window.json"] == nil || entries["edges.jsonl"] == nil {
		return fail(errors.New("incomplete checkpoint"))
	}
	return f, entries, nil
}

func (w *sweepDirectionWriter) materializeCheckpointDetails() error {
	if w.checkpoints == nil {
		return nil
	}
	store := w.checkpoints
	sort.Slice(store.commits, func(i, j int) bool { return store.commits[i].start.Before(store.commits[j].start) })
	for _, c := range store.commits {
		err := func() error {
			f, z, err := readWindowZip(store.files.root, c.name)
			if err != nil {
				return err
			}
			defer f.Close()
			if info, err := f.Stat(); err != nil || !os.SameFile(info, c.info) || info.Size() != c.info.Size() || !info.ModTime().Equal(c.info.ModTime()) {
				return errors.New("window checkpoint changed after publication")
			}
			d := z["traffic.csv"]
			if d == nil {
				return errors.New("checkpoint lost traffic detail")
			}
			src, err := d.Open()
			if err != nil {
				return err
			}
			defer src.Close()
			_, err = io.Copy(w.raw.f, src)
			return err
		}()
		if err != nil {
			return fmt.Errorf("finalize checkpoint %s: %w", c.name, err)
		}
	}
	return nil
}

func (w *sweepDirectionWriter) closeCheckpoints(prune bool) {
	s := w.checkpoints
	if s == nil {
		return
	}
	if prune {
		for _, c := range s.commits {
			info, err := s.files.root.Lstat(c.name)
			if err == nil && info.Mode().IsRegular() && os.SameFile(c.info, info) && c.info.Size() == info.Size() && c.info.ModTime().Equal(info.ModTime()) {
				_ = s.files.root.Remove(c.name)
			}
		}
	}
	s.files.Close()
	if prune {
		_ = w.a.root.Remove(s.name)
	} // only if empty; never recursive
	w.checkpoints = nil
}

// Return untouched nodes in the original bisection tree. In particular, a
// reboot after the left child completed will not query its capped parent
// again, and will not expand or slide any five-minute boundaries.
func remainingSweepWindows(start, end time.Time, complete, capped []ExtractionWindow) ([]ExtractionWindow, error) {
	covered := append(slices.Clone(complete), capped...)
	sortExtractionWindows(covered)
	merged := make([]ExtractionWindow, 0, len(covered))
	for _, win := range covered {
		if win.Start.Before(start) || win.EndExclusive.After(end) || !win.Start.Before(win.EndExclusive) ||
			!win.Start.Equal(win.Start.Truncate(sweepMinWindow)) || !win.EndExclusive.Equal(win.EndExclusive.Truncate(sweepMinWindow)) {
			return nil, errors.New("checkpoint interval outside the original sweep grid")
		}
		n := len(merged)
		if n != 0 {
			if win.Start.Before(merged[n-1].EndExclusive) {
				return nil, errors.New("overlapping committed sweep windows")
			}
			if win.Start.Equal(merged[n-1].EndExclusive) {
				merged[n-1].EndExclusive = win.EndExclusive
				continue
			}
		}
		merged = append(merged, win)
	}
	var gaps []ExtractionWindow
	var visit func(time.Time, time.Time)
	visit = func(s, e time.Time) {
		i := sort.Search(len(merged), func(i int) bool { return merged[i].EndExclusive.After(s) })
		if i == len(merged) || !merged[i].Start.Before(e) {
			gaps = append(gaps, ExtractionWindow{Start: s, EndExclusive: e})
			return
		}
		if !merged[i].Start.After(s) && !merged[i].EndExclusive.Before(e) {
			return
		}
		m := s.Add((e.Sub(s) / sweepMinWindow / 2) * sweepMinWindow)
		visit(s, m)
		visit(m, e)
	}
	for s := start; s.Before(end); {
		e := s.Add(sweepMaxWindow)
		if e.After(end) {
			e = end
		}
		visit(s, e)
		s = e
	}
	return gaps, nil
}

func validateWindowMeta(m sweepWindowMeta, w *sweepDirectionWriter, id string) error {
	if id == "" || m.Version != 1 || m.RunID != id || m.Application != w.record.Application || m.LabelHref != w.record.LabelHref ||
		m.Direction != w.record.Direction || m.Detail != w.a.detail || !m.Start.Equal(w.a.start) || !m.End.Equal(w.a.end) ||
		!slices.Equal(m.Keys, w.a.keys) || len(m.Complete)+len(m.Capped) == 0 || m.Ambiguous < 0 || m.Rows < m.Ambiguous {
		return errors.New("checkpoint belongs to a different run, direction, range, or schema")
	}
	for _, win := range m.Complete {
		if win.Reason != "" || win.RetainedRows != 0 {
			return errors.New("invalid complete window in checkpoint")
		}
	}
	var caps int64
	for _, win := range m.Capped {
		if win.Reason == "" || win.RetainedRows <= 0 || win.EndExclusive.Sub(win.Start) != sweepMinWindow || int64(win.RetainedRows) > m.Rows-caps {
			return errors.New("invalid retained capped window in checkpoint")
		}
		caps += int64(win.RetainedRows)
	}
	_, err := remainingSweepWindows(w.a.start, w.a.end, m.Complete, m.Capped)
	return err
}

// Read through EOF to check the ZIP entry's CRC. Never deserialize an entire
// row collection into memory. Reject metadata trailing a valid JSON value.
func readWindowMeta(z *zip.File) (m sweepWindowMeta, err error) {
	f, err := z.Open()
	if err != nil {
		return m, err
	}
	defer f.Close()
	dec := json.NewDecoder(f)
	if err = dec.Decode(&m); err != nil {
		return m, err
	}
	if _, err = dec.Token(); err != io.EOF {
		return m, errors.New("invalid checkpoint metadata trailer or checksum")
	}
	return m, nil
}

func readWindowEdges(ctx context.Context, z *zip.File, m sweepWindowMeta) (map[sweepEdge]sweepCounts, error) {
	f, err := z.Open()
	if err != nil {
		return nil, err
	}
	defer f.Close()
	dec := json.NewDecoder(f)
	edges := map[sweepEdge]sweepCounts{}
	var rows, uncertain int64
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		var e sweepWindowEdge
		err := dec.Decode(&e)
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		if _, dup := edges[e.Edge]; dup || e.Count.Rows < 1 || e.Count.Rows > m.Rows-rows || e.Count.Flows < 0 {
			return nil, errors.New("invalid checkpoint edge counts")
		}
		edges[e.Edge] = e.Count
		rows += e.Count.Rows
		if e.Edge.Ownership == "uncertain" {
			uncertain += e.Count.Rows
		}
	}
	if rows != m.Rows || uncertain != m.Ambiguous {
		return nil, errors.New("checkpoint summary does not account for the committed rows")
	}
	return edges, nil
}

type sweepDetailVerifier struct {
	windows     map[[2]string]bool // true for capped
	caps        map[[2]string]int64
	n, expected int64
	width       int
}

func newSweepDetailVerifier(m sweepWindowMeta, width int) *sweepDetailVerifier {
	v := &sweepDetailVerifier{windows: map[[2]string]bool{}, caps: map[[2]string]int64{}, expected: m.Rows, width: width}
	for _, wins := range [][]ExtractionWindow{m.Complete, m.Capped} {
		for _, win := range wins {
			k := [2]string{sweepTime(win.Start), sweepTime(win.EndExclusive)}
			v.windows[k] = win.RetainedRows > 0
			if win.RetainedRows > 0 {
				v.caps[k] = int64(win.RetainedRows)
			}
		}
	}
	return v
}
func (v *sweepDetailVerifier) add(row []string) error {
	if len(row) != v.width || v.width < 19 || v.n >= v.expected {
		return errors.New("wrong detail schema or too many checkpoint rows")
	}
	k := [2]string{row[16], row[17]}
	cap, ok := v.windows[k]
	if !ok || cap && row[18] != "partial" || !cap && row[18] != "complete" {
		return errors.New("traffic row has no matching saved terminal window")
	}
	v.n++
	if cap {
		v.caps[k]--
		if v.caps[k] < 0 {
			return errors.New("too many rows in capped checkpoint window")
		}
	}
	return nil
}
func (v *sweepDetailVerifier) finish() error {
	if v.n != v.expected {
		return errors.New("missing checkpoint traffic rows")
	}
	for _, n := range v.caps {
		if n != 0 {
			return errors.New("capped window has missing rows")
		}
	}
	return nil
}

func (w *sweepDirectionWriter) importActiveWindow(ctx context.Context, old *os.Root, name, runID string) error {
	f, z, err := readWindowZip(old, name)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	m, err := readWindowMeta(z["window.json"])
	if err != nil {
		return err
	}
	if err = validateWindowMeta(m, w, runID); err != nil {
		return err
	}
	if name != windowFile(m) || (z["traffic.csv"] != nil) != m.Detail {
		return errors.New("unexpected checkpoint file or schema")
	}
	edges, err := readWindowEdges(ctx, z["edges.jsonl"], m)
	if err != nil {
		return err
	}
	detail := func(out *csv.Writer) error {
		in, err := z["traffic.csv"].Open()
		if err != nil {
			return err
		}
		defer in.Close()
		reader := csv.NewReader(in)
		reader.ReuseRecord = true
		verify := newSweepDetailVerifier(m, len(w.a.detailHeader()))
		for {
			if err := ctx.Err(); err != nil {
				return err
			}
			row, err := reader.Read()
			if err == io.EOF {
				break
			}
			if err != nil {
				return err
			}
			if err = verify.add(row); err != nil {
				return err
			}
			if out == nil {
				for _, cell := range row {
					if safeCSVCell(cell) != cell {
						return errors.New("unsafe cell in saved checkpoint")
					}
				}
			} else if err = out.Write(sweepCells(row)); err != nil {
				return err
			}
		}
		return verify.finish()
	}
	if w.a.inPlace {
		if m.Detail {
			if err := detail(nil); err != nil {
				return err
			}
		}
		if err := verifyResumeInput(old, name, info); err != nil {
			return err
		}
		first, _ := windowBounds(m)
		w.recordCheckpoint(sweepLocalWindow{name, info, first}, m, edges)
		return nil
	}
	m.RunID = w.newMeta(nil, nil).RunID // the successor is a self-contained snapshot
	return w.saveCheckpoint(m, edges, detail)
}

func (r *sweepResumeInput) seedDirection(ctx context.Context, w *sweepDirectionWriter) ([]ExtractionWindow, error) {
	if w.err != nil {
		return nil, w.err
	}
	rec := r.Directions[w.slot]
	if w.a.inPlace {
		// This app's prior reports have already been transferred to
		// durable checkpoints or were retained as finished directions.
		rec = *w.record
	}
	if rec.Application != w.record.Application || rec.LabelHref != w.record.LabelHref || rec.Direction != w.record.Direction {
		return nil, errors.New("resume direction identity changed")
	}
	if rec.Status == "complete" || rec.Status == "partial" {
		if err := r.seedPublished(ctx, w, rec); err != nil {
			return nil, err
		}
	} else if r.Resume != nil {
		name := w.checkpointDir()
		info, err := r.root.Lstat(name)
		if err == nil {
			if !info.IsDir() {
				return nil, errors.New("unexpected resume checkpoint directory")
			}
			dir, err := r.root.OpenRoot(name)
			if err != nil {
				return nil, err
			}
			defer dir.Close()
			if actual, err := dir.Stat("."); err != nil || !os.SameFile(info, actual) {
				return nil, errors.New("resume checkpoint directory changed")
			}
			if w.a.inPlace {
				pinned, err := dir.OpenRoot(".")
				if err != nil {
					return nil, err
				}
				w.checkpoints = &sweepWindowStore{name: name, files: &sweepArtifacts{root: pinned, pending: map[*sweepOutput]bool{}, syncOutput: w.a.syncOutput}}
			}
			d, err := dir.Open(".")
			if err != nil {
				return nil, err
			}
			files, err := d.ReadDir(-1)
			d.Close()
			if err != nil {
				return nil, err
			}
			for _, f := range files {
				if strings.HasPrefix(f.Name(), ".pending-") {
					continue
				} // unfinished writer, never ingest
				if err := ctx.Err(); err != nil {
					return nil, err
				}
				if !strings.HasPrefix(f.Name(), "leaf-") || !strings.HasSuffix(f.Name(), ".zip") {
					return nil, errors.New("unexpected file in checkpoint directory")
				}
				if err := w.importActiveWindow(ctx, dir, f.Name(), r.Resume.RunID); err != nil {
					return nil, fmt.Errorf("recover %s: %w", f.Name(), err)
				}
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}
	return remainingSweepWindows(w.a.start, w.a.end, w.complete, w.capped)
}

func (r *sweepResumeInput) seedPublished(ctx context.Context, w *sweepDirectionWriter, rec sweepDirectionRecord) error {
	c, err := r.coverage(ctx, w.slot)
	if err != nil {
		return err
	}
	if len(c.Complete)+len(c.Capped) == 0 {
		if rec.Rows != 0 {
			return errors.New("published direction has rows without completed coverage")
		}
		return nil
	}
	m := w.newMeta(c.Complete, c.Capped)
	m.Rows, m.Ambiguous = rec.Rows, rec.Ambiguous
	edges := make(map[sweepEdge]sweepCounts)
	var total, ambiguous int64
	err = r.readDirectionSummary(ctx, w.slot, func(row []string) error {
		if len(row) != len(sweepEdgeHeader) {
			return errors.New("invalid saved dependency schema")
		}
		proto, e1 := strconv.Atoi(row[7])
		port, e2 := strconv.Atoi(row[8])
		n, e3 := strconv.ParseInt(row[11], 10, 64)
		flows, e4 := strconv.ParseInt(row[12], 10, 64)
		date := func(v string) (time.Time, error) {
			if v == "" {
				return time.Time{}, nil
			}
			return time.Parse(time.RFC3339Nano, v)
		}
		first, e5 := date(row[13])
		last, e6 := date(row[14])
		if errors.Join(e1, e2, e3, e4, e5, e6) != nil || n < 1 || n > m.Rows-total || flows < 0 {
			return errors.New("invalid saved dependency counts")
		}
		// Older CSVs escaped spreadsheet formulas. Such text can collide
		// with a legitimate apostrophe-prefixed label; don't guess its raw identity.
		for _, idx := range []int{3, 5, 9, 10} {
			if s := row[idx]; strings.HasPrefix(s, "'") && safeCSVCell(s[1:]) == s {
				return errAmbiguousOldSweepEdge
			}
		}
		k := sweepEdge{sweepEndpoint{row[3], row[4]}, sweepEndpoint{row[5], row[6]}, proto, port, row[9], row[10], row[16]}
		if _, dup := edges[k]; dup {
			return errors.New("duplicate summary edge in old sweep")
		}
		edges[k] = sweepCounts{Rows: n, Flows: flows, First: first, Last: last}
		total += n
		if k.Ownership == "uncertain" {
			ambiguous += n
		}
		return nil
	})
	if errors.Is(err, errAmbiguousOldSweepEdge) {
		return nil
	} // redo this direction; never change its edge identities
	if err != nil {
		return err
	}
	if total != m.Rows || ambiguous != m.Ambiguous {
		return errors.New("old direction summary does not account for all retained rows")
	}
	return w.saveCheckpoint(m, edges, func(out *csv.Writer) error {
		// The reader already audits each row's coverage/status and retained
		// counts, verifies the CSV schema and rejects unsafe spreadsheet cells.
		return r.readDirectionDetail(ctx, w.slot, out.Write)
	})
}

var errAmbiguousOldSweepEdge = errors.New("formatted summary edge has ambiguous raw identity")
