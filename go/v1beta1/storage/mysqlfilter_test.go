package storage_test

import (
	"reflect"
	"strings"
	"testing"

	"github.com/grafeas/grafeas/go/v1beta1/storage"
)

func TestParseFilter(t *testing.T) {
	tests := []struct {
		filter, prefix, wantSQL string
		wantArgs                []interface{}
	}{
		{`note_name="test_note_1"`, "", `(JSON_EXTRACT(data, ?) = ?)`, []interface{}{"$.note_name", "test_note_1"}},
		{`note_name="test_note_1"`, "o.", `(JSON_EXTRACT(o.data, ?) = ?)`, []interface{}{"$.note_name", "test_note_1"}},
		{`resource.uri="u" AND kind="BUILD"`, "", `((JSON_EXTRACT(data, ?) = ?) AND (JSON_EXTRACT(data, ?) = ?))`,
			[]interface{}{"$.resource.uri", "u", "$.kind", int64(2)}},
		{`create_time>=10 OR NOT name!="a"`, "", `((JSON_EXTRACT(data, ?) >= ?) OR (NOT (JSON_EXTRACT(data, ?) != ?)))`,
			[]interface{}{"$.create_time", int64(10), "$.name", "a"}},
		{`build_options.$tier="gold"`, "", `(JSON_EXTRACT(data, ?) = ?)`, []interface{}{"$.build_options.$tier", "gold"}},
	}
	for _, tt := range tests {
		var fs storage.MysqlFilterSql
		sql, args, err := fs.ParseFilter(tt.filter, tt.prefix)
		if err != nil {
			t.Errorf("ParseFilter(%q) returned error: %v", tt.filter, err)
			continue
		}
		if sql != tt.wantSQL {
			t.Errorf("ParseFilter(%q) sql = %q, want %q", tt.filter, sql, tt.wantSQL)
		}
		if !reflect.DeepEqual(args, tt.wantArgs) {
			t.Errorf("ParseFilter(%q) args = %#v, want %#v", tt.filter, args, tt.wantArgs)
		}
	}
}

func TestParseFilterBindsInjectedString(t *testing.T) {
	payload := `x") OR 1=1 -- `
	var fs storage.MysqlFilterSql
	sql, args, err := fs.ParseFilter(`note_name="x\") OR 1=1 -- "`, "")
	if err != nil {
		t.Fatalf("ParseFilter returned error: %v", err)
	}
	if strings.Contains(sql, "1=1") || strings.Contains(sql, `"`) {
		t.Errorf("filter value leaked into SQL text: %q", sql)
	}
	if want := []interface{}{"$.note_name", payload}; !reflect.DeepEqual(args, want) {
		t.Errorf("args = %#v, want %#v", args, want)
	}
}

func TestParseFilterSyntaxErrorIsBounded(t *testing.T) {
	var fs storage.MysqlFilterSql
	_, _, err := fs.ParseFilter(strings.Repeat("=", 2000), "")
	if err == nil {
		t.Fatal("ParseFilter accepted a malformed filter")
	}
	if len(err.Error()) > 1000 {
		t.Errorf("syntax error message is %d bytes; want it independent of filter length", len(err.Error()))
	}
}

func TestParseFilterRejectsUnsupportedInput(t *testing.T) {
	for _, filter := range []string{
		`sleep(10)`,
		`note_name="a" AND sleep(10)`,
		`note_name=sleep(10)`,
		`note_name`,
		`"a"="a"`,
		`(`,
	} {
		var fs storage.MysqlFilterSql
		sql, args, err := fs.ParseFilter(filter, "")
		if err == nil && strings.Contains(sql, "sleep") {
			t.Errorf("ParseFilter(%q) = %q, %v; want function call rejected", filter, sql, args)
		}
	}
	var fs storage.MysqlFilterSql
	if _, _, err := fs.ParseFilter(`note_name="a"`, "x; DROP TABLE notes; --"); err == nil {
		t.Errorf("ParseFilter accepted a data prefix that is not allowlisted")
	}
}
