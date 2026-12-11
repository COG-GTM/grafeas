package storage_test

import (
	"database/sql"
	"database/sql/driver"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"

	"github.com/grafeas/grafeas/go/v1beta1/storage"
	"golang.org/x/net/context"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// recordingDriver is a database/sql driver that records every query and its
// arguments and answers with empty results, so MySQLStore can be exercised
// without a MySQL server.
type recordingDriver struct {
	mu      sync.Mutex
	queries []recordedQuery
}

type recordedQuery struct {
	query string
	args  []driver.Value
}

func (d *recordingDriver) Open(string) (driver.Conn, error) { return &recordingConn{d}, nil }

func (d *recordingDriver) recorded() []recordedQuery {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]recordedQuery(nil), d.queries...)
}

type recordingConn struct{ d *recordingDriver }

func (c *recordingConn) Prepare(query string) (driver.Stmt, error) {
	return &recordingStmt{c.d, query}, nil
}
func (c *recordingConn) Close() error              { return nil }
func (c *recordingConn) Begin() (driver.Tx, error) { return nil, fmt.Errorf("not supported") }

type recordingStmt struct {
	d     *recordingDriver
	query string
}

func (s *recordingStmt) Close() error  { return nil }
func (s *recordingStmt) NumInput() int { return -1 }
func (s *recordingStmt) Exec([]driver.Value) (driver.Result, error) {
	return nil, fmt.Errorf("not supported")
}
func (s *recordingStmt) Query(args []driver.Value) (driver.Rows, error) {
	s.d.mu.Lock()
	s.d.queries = append(s.d.queries, recordedQuery{s.query, args})
	s.d.mu.Unlock()
	switch {
	case strings.Contains(s.query, "COUNT(*)"):
		return &staticRows{cols: []string{"count"}, rows: [][]driver.Value{{int64(0)}}}, nil
	case strings.HasPrefix(s.query, "SELECT data FROM notes"):
		return &staticRows{cols: []string{"data"}, rows: [][]driver.Value{{[]byte("{}")}}}, nil
	}
	return &staticRows{cols: []string{"id", "data"}}, nil
}

type staticRows struct {
	cols []string
	rows [][]driver.Value
}

func (r *staticRows) Columns() []string { return r.cols }
func (r *staticRows) Close() error      { return nil }
func (r *staticRows) Next(dest []driver.Value) error {
	if len(r.rows) == 0 {
		return io.EOF
	}
	copy(dest, r.rows[0])
	r.rows = r.rows[1:]
	return nil
}

var registerOnce sync.Once
var testDriver = &recordingDriver{}

func newRecordingStore(t *testing.T) (*storage.MySQLStore, *recordingDriver) {
	registerOnce.Do(func() { sql.Register("grafeas-mysql-recording", testDriver) })
	testDriver.mu.Lock()
	testDriver.queries = nil
	testDriver.mu.Unlock()
	db, err := sql.Open("grafeas-mysql-recording", "")
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	return &storage.MySQLStore{DB: db}, testDriver
}

// TestMySQLListFilterInjection is a regression test for SQL injection through
// the filter of the List* calls: filter values must reach the database as bound
// arguments, never as part of the query text.
func TestMySQLListFilterInjection(t *testing.T) {
	const filter = `note_name="x\") OR 1=1 -- "`
	const payload = `x") OR 1=1 -- `
	ctx := context.Background()
	calls := map[string]func(*storage.MySQLStore) error{
		"ListOccurrences": func(s *storage.MySQLStore) error {
			_, _, err := s.ListOccurrences(ctx, "p1", filter, "", 10)
			return err
		},
		"ListNotes": func(s *storage.MySQLStore) error {
			_, _, err := s.ListNotes(ctx, "p1", filter, "", 10)
			return err
		},
		"ListNoteOccurrences": func(s *storage.MySQLStore) error {
			_, _, err := s.ListNoteOccurrences(ctx, "p1", "n1", filter, "", 10)
			return err
		},
	}
	for name, call := range calls {
		t.Run(name, func(t *testing.T) {
			s, d := newRecordingStore(t)
			if err := call(s); err != nil {
				t.Fatalf("%s returned error: %v", name, err)
			}
			bound := 0
			for _, q := range d.recorded() {
				if strings.Contains(q.query, "1=1") {
					t.Errorf("filter value was spliced into the query: %q", q.query)
				}
				if got, want := len(q.args), strings.Count(q.query, "?"); got != want {
					t.Errorf("query %q has %d placeholders but %d args", q.query, want, got)
				}
				for _, a := range q.args {
					if a == payload {
						bound++
					}
				}
			}
			if bound != 2 {
				t.Errorf("filter value bound in %d queries, want 2 (list and count)", bound)
			}
		})
	}
}

func TestMySQLListRejectsInvalidFilter(t *testing.T) {
	for _, filter := range []string{`note_name="a" OR sleep(10)`, `note_name`, `(`} {
		s, d := newRecordingStore(t)
		_, _, err := s.ListNotes(context.Background(), "p1", filter, "", 10)
		if status.Code(err) != codes.InvalidArgument {
			t.Errorf("ListNotes(%q) error = %v, want InvalidArgument", filter, err)
		}
		if q := d.recorded(); len(q) != 0 {
			t.Errorf("queries were run for invalid filter %q: %v", filter, q)
		}
	}
}
