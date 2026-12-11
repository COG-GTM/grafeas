// Copyright 2019 The Grafeas Authors. All rights reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//    http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package storage

import (
	"fmt"
	"regexp"

	syntax "github.com/grafeas/grafeas/cel"
	"github.com/grafeas/grafeas/go/filtering/common"
	"github.com/grafeas/grafeas/go/filtering/operators"
	"github.com/grafeas/grafeas/go/filtering/parser"
)

// mysqlFieldPattern is the allowlist for filter field names. Field names are
// turned into JSON paths, which are bound as query parameters as well.
var mysqlFieldPattern = regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$]*$`)

// mysqlDataColumns allowlists the JSON columns a filter may be applied to.
var mysqlDataColumns = map[string]string{
	"":   "data",
	"o.": "o.data",
}

var mysqlComparisonOps = map[string]string{
	operators.Equals:        "=",
	operators.Greater:       ">",
	operators.GreaterEquals: ">=",
	operators.Less:          "<",
	operators.LessEquals:    "<=",
	operators.NotEquals:     "!=",
}

var mysqlLogicalOps = map[string]string{
	operators.LogicalAnd: "AND",
	operators.LogicalOr:  "OR",
}

var mysqlKindValues = map[string]int{
	"VULNERABILITY": 1,
	"BUILD":         2,
	"IMAGE":         3,
	"PACKAGE":       4,
	"DEPLOYMENT":    5,
	"DISCOVERY":     6,
	"ATTESTATION":   7,
	"INTOTO":        8,
}

var mysqlKindPattern = regexp.MustCompile(`kind=".*?"`)

// MysqlFilterSql translates a filter expression into a parameterized SQL
// condition. The generated SQL only contains fixed operators, the allowlisted
// data column and "?" placeholders; every field path and constant from the
// filter is returned separately as a query argument.
type MysqlFilterSql struct {
	column string
	args   []interface{}
}

func (fs *MysqlFilterSql) sqlFromCall(call *syntax.Expr_Call) (string, error) {
	args := call.GetArgs()
	if op, ok := mysqlLogicalOps[call.GetFunction()]; ok {
		if len(args) != 2 {
			return "", fmt.Errorf("operator %q expects 2 arguments", call.GetFunction())
		}
		left, err := fs.makeSql(args[0])
		if err != nil {
			return "", err
		}
		right, err := fs.makeSql(args[1])
		if err != nil {
			return "", err
		}
		return fmt.Sprintf("(%s %s %s)", left, op, right), nil
	}
	if call.GetFunction() == operators.LogicalNot {
		if len(args) != 1 {
			return "", fmt.Errorf("operator %q expects 1 argument", call.GetFunction())
		}
		operand, err := fs.makeSql(args[0])
		if err != nil {
			return "", err
		}
		return fmt.Sprintf("(NOT %s)", operand), nil
	}
	if op, ok := mysqlComparisonOps[call.GetFunction()]; ok {
		if len(args) != 2 {
			return "", fmt.Errorf("operator %q expects 2 arguments", call.GetFunction())
		}
		left, err := fs.makeOperand(args[0])
		if err != nil {
			return "", err
		}
		right, err := fs.makeOperand(args[1])
		if err != nil {
			return "", err
		}
		return fmt.Sprintf("(%s %s %s)", left, op, right), nil
	}
	return "", fmt.Errorf("unsupported operator or function %q in filter", call.GetFunction())
}

// fieldPath returns the dotted path of an identifier or field selection,
// rejecting any name that is not on the allowlist.
func fieldPath(node *syntax.Expr) (string, error) {
	switch node.GetExprKind().(type) {
	case *syntax.Expr_IdentExpr:
		name := node.GetIdentExpr().GetName()
		if !mysqlFieldPattern.MatchString(name) {
			return "", fmt.Errorf("invalid field name %q in filter", name)
		}
		return name, nil
	case *syntax.Expr_SelectExpr:
		sel := node.GetSelectExpr()
		if !mysqlFieldPattern.MatchString(sel.GetField()) {
			return "", fmt.Errorf("invalid field name %q in filter", sel.GetField())
		}
		operand, err := fieldPath(sel.GetOperand())
		if err != nil {
			return "", err
		}
		return operand + "." + sel.GetField(), nil
	}
	return "", fmt.Errorf("unsupported field expression in filter")
}

// makeOperand renders one side of a comparison: a field or a constant.
func (fs *MysqlFilterSql) makeOperand(node *syntax.Expr) (string, error) {
	switch node.GetExprKind().(type) {
	case *syntax.Expr_IdentExpr, *syntax.Expr_SelectExpr:
		path, err := fieldPath(node)
		if err != nil {
			return "", err
		}
		fs.args = append(fs.args, "$."+path)
		return fmt.Sprintf("JSON_EXTRACT(%s, ?)", fs.column), nil
	case *syntax.Expr_ConstExpr:
		c := node.GetConstExpr()
		switch c.GetConstantKind().(type) {
		case *syntax.Constant_Int64Value:
			fs.args = append(fs.args, c.GetInt64Value())
		case *syntax.Constant_Uint64Value:
			fs.args = append(fs.args, c.GetUint64Value())
		case *syntax.Constant_DoubleValue:
			fs.args = append(fs.args, c.GetDoubleValue())
		case *syntax.Constant_StringValue:
			fs.args = append(fs.args, c.GetStringValue())
		default:
			return "", fmt.Errorf("unsupported constant in filter")
		}
		return "?", nil
	}
	return "", fmt.Errorf("unsupported comparison operand in filter")
}

func (fs *MysqlFilterSql) makeSql(node *syntax.Expr) (string, error) {
	if call, ok := node.GetExprKind().(*syntax.Expr_CallExpr); ok {
		return fs.sqlFromCall(call.CallExpr)
	}
	return "", fmt.Errorf("filter must be a comparison or a logical expression")
}

// ParseFilter translates filter into a SQL condition for the JSON column
// selected by data_prefix ("" or "o.") and returns the values to bind to the
// condition's placeholders, in order.
func (fs *MysqlFilterSql) ParseFilter(filter string, data_prefix string) (string, []interface{}, error) {
	column, ok := mysqlDataColumns[data_prefix]
	if !ok {
		return "", nil, fmt.Errorf("invalid data prefix %q", data_prefix)
	}
	fs.column = column
	fs.args = nil

	// Kinds are stored as their enum number, so replace kind="NAME" with the
	// matching integer before parsing.
	if indices := mysqlKindPattern.FindStringIndex(filter); indices != nil {
		kind := mysqlKindValues[filter[indices[0]+6:indices[1]-1]]
		filter = filter[:indices[0]+5] + fmt.Sprintf("%d", kind) + filter[indices[1]:]
	}
	result, parseErrs := parser.Parse(common.NewStringSource(filter, "urlParam"))
	if parseErrs != nil {
		return "", nil, fmt.Errorf("invalid filter: %s", parseErrs.GetErrors()[0].Message)
	}
	sql, err := fs.makeSql(result.Expr)
	if err != nil {
		return "", nil, err
	}
	return sql, fs.args, nil
}
